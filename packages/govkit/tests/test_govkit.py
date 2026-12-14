import asyncio
import copy
import json
import os
import sys
import time

import pytest

HERE = os.path.dirname(__file__)
sys.path.insert(0, os.path.join(HERE, "stub"))
sys.path.insert(0, os.path.dirname(HERE))

from govkit import security as S  # noqa: E402
from govkit.ledger import ClaimRefused, ZKEnhancedGovernanceEngine  # noqa: E402

S.warm_up()


def run(coro):
    return asyncio.run(coro)


def new_engine(**cfg):
    return ZKEnhancedGovernanceEngine(cfg)


async def act(eng, risk, **kw):
    return await eng.execute_governed_action({"risk": risk, "reasons": kw.pop("reasons", [])}, "tok", **kw)


def always_true(_m, _s):
    return True


def vb(bundle, verify, entry=None, claim="risk_threshold", threshold=0.5):
    entry = entry or bundle["attestation"]["body"]["entry_id"]
    return S.verify_bundle(bundle, verify, expected_entry_id=entry,
                           expected_claim_type=claim, expected_threshold=threshold)


# ---------------------------------------------------------------- primitives

def test_jacobi_matches_euler_criterion():
    import secrets
    for _ in range(40):
        x = secrets.randbelow(S.P - 1) + 1
        assert (S.jacobi(x, S.P) == 1) == (pow(x, S.Q, S.P) == 1)


def test_fixed_pow_matches_pow():
    import secrets
    for _ in range(20):
        e = secrets.randbelow(S.Q)
        assert S.fixed_pow(S.H, e) == pow(S.H, e, S.P)


def test_range_proof_roundtrip_and_tamper():
    v, s = 12345, S.rand_scalar()
    C = S.commit(v, s)
    pr = S.prove_range(v, s, C, b"ctx")
    assert S.verify_range(C, pr, b"ctx")
    assert not S.verify_range(C, pr, b"other-ctx")
    bad = copy.deepcopy(pr.bit_proofs)
    bad[3] = S.BitProof(**{**bad[3].__dict__, "z0": (bad[3].z0 + 1) % S.Q})
    assert not S.verify_range(C, S.RangeProof(pr.bit_commitments, bad), b"ctx")


def test_non_member_bit_commitment_rejected():
    v, s = 7, S.rand_scalar()
    C = S.commit(v, s)
    pr = S.prove_range(v, s, C, b"ctx")
    cs = list(pr.bit_commitments)
    cs[5] = S.P - cs[5]  # negation leaves the prime-order subgroup
    assert not S.verify_range(C, S.RangeProof(cs, pr.bit_proofs), b"ctx")


def test_refuses_out_of_range_value():
    with pytest.raises(ValueError):
        s = S.rand_scalar()
        S.prove_range(1 << S.K_BITS, s, S.commit(1 << S.K_BITS, s), b"x")


# ---------------------------------------------------------------- engine, honest path

def _leaks_risk(obj, scaled_risk, path="bundle"):
    """Structural leak check (a substring test on the JSON is flaky: the bundle
    is ~50 KB of random hex, so "31000" turns up by chance about 1 run in 10).
    Returns where the bundle carries an "opening" key, at any depth, or an
    integer field equal to the scaled risk. bool is not a number here."""
    found = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            if k == "opening":
                found.append(f"{path}.{k}")
            found += _leaks_risk(v, scaled_risk, f"{path}.{k}")
    elif isinstance(obj, (list, tuple)):
        for i, v in enumerate(obj):
            found += _leaks_risk(v, scaled_risk, f"{path}[{i}]")
    elif isinstance(obj, int) and not isinstance(obj, bool) and obj == scaled_risk:
        found.append(path)
    return found


def test_leak_check_catches_an_injected_opening_or_risk_field():
    eng, resp, bundle = _honest_bundle(0.31)
    assert _leaks_risk(json.loads(json.dumps(bundle)), 31000) == []
    for where, key, value in [
        (("commitment", "body"), "opening", {"r": 31000}),
        (("attestation", "body"), "opening", "ab"),
        (("attestation", "body", "proof"), "risk_scaled", 31000),
        (("commitment", "body"), "note", [1, {"deep": 31000}]),
    ]:
        b = copy.deepcopy(bundle)
        node = b
        for part in where:
            node = node[part]
        node[key] = value
        assert _leaks_risk(b, 31000), (where, key)
    b = copy.deepcopy(bundle)
    b["x"] = {"y": [{"opening": 1}]}
    assert _leaks_risk(b, 31000) == ["bundle.x.y[0].opening"]


def test_sync_proof_verifies_in_engine_and_standalone():
    async def go():
        eng = new_engine()
        resp = await act(eng, 0.31, generate_proofs=True, proof_mode="sync")
        assert resp["attestations"]["errors"] == []
        att = resp["attestations"]["generated"][0]
        assert eng.verify_attestation(att)["valid"]
        bundle = json.loads(json.dumps(eng.export_attestation_bundle(att)))  # over the wire
        out = vb(bundle, eng.crypto.verify)
        assert out["valid"] and out["threshold"] == 0.5
        assert _leaks_risk(bundle, 31000) == []  # no opening, and the scaled risk never appears
    run(go())


def test_background_mode_with_same_thread_sqlite():
    async def go():
        eng = new_engine()
        resps = [await act(eng, 0.1 + i * 0.03, generate_proofs=True) for i in range(4)]
        assert all("pending" in r["attestations"] for r in resps)
        await eng.drain_proofs()
        for r in resps:
            atts = eng.list_attestations(r["result"]["entry_id"])
            assert len(atts) == 1
            assert eng.verify_attestation(atts[0]["attestation_id"])["valid"]
    run(go())


def test_on_demand_proof_later():
    async def go():
        eng = new_engine()
        resp = await act(eng, 0.2)
        att = await eng.prove_risk_threshold(resp["result"]["entry_id"])
        assert eng.verify_attestation(att)["valid"]
    run(go())


def test_policy_and_review_attestations():
    async def go():
        eng = new_engine()
        resp = await act(eng, 0.2, reasons=["pii:email", "other"], generate_proofs=True,
                         proof_claims=["policy_redaction"], proof_mode="sync")
        att = resp["attestations"]["generated"][0]
        v = eng.verify_attestation(att)
        assert v["valid"] and v["payload"]["rules_fired"] == ["pii:email"]
        res = eng.resolve_review(resp["result"]["entry_id"], "alice", True, generate_proof=True)
        assert eng.verify_attestation(res["attestation_id"])["valid"]
    run(go())


# ---------------------------------------------------------------- refusals

def test_false_claim_refused():
    async def go():
        eng = new_engine()
        resp = await act(eng, 0.7, generate_proofs=True, proof_mode="sync")
        assert resp["attestations"]["generated"] == []
        assert "claim is false" in resp["attestations"]["errors"][0]
    run(go())


def test_threshold_outside_policy_refused():
    async def go():
        eng = new_engine()
        resp = await act(eng, 0.2, generate_proofs=True, proof_mode="sync", risk_threshold=0.3)
        assert "zk_allowed_thresholds" in resp["attestations"]["errors"][0]
    run(go())


def test_one_proof_per_entry_and_threshold_is_idempotent():
    async def go():
        eng = new_engine()
        resp = await act(eng, 0.2)
        a = await eng.prove_risk_threshold(resp["result"]["entry_id"])
        b = await eng.prove_risk_threshold(resp["result"]["entry_id"])
        assert a == b and len(eng.list_attestations(resp["result"]["entry_id"])) == 1
    run(go())


def test_resolve_review_never_raises_on_attestation_failure():
    eng = new_engine()

    def boom(*a, **k):
        raise RuntimeError("disk full")
    eng.attestations.store = boom
    res = eng.resolve_review("e1", "alice", True, generate_proof=True)
    assert res["final_decision"] == "ALLOW" and "attestation_error" in res


# ---------------------------------------------------------------- attacks from the review

def _honest_bundle(risk=0.2):
    async def go():
        eng = new_engine()
        resp = await act(eng, risk, generate_proofs=True, proof_mode="sync")
        return eng, resp, eng.export_attestation_bundle(resp["attestations"]["generated"][0])
    return run(go())


def test_attack_self_made_commitment_is_rejected():
    """The original flaw: anyone could commit to r=0 and prove it."""
    eng, resp, bundle = _honest_bundle(0.45)
    forged = copy.deepcopy(bundle)
    s = S.rand_scalar()
    C_fake = S.commit(0, s)
    forged["commitment"]["body"]["commitment"] = format(C_fake, "x")
    # Even with signatures bypassed, the attestation no longer references it...
    assert not vb(forged, always_true)["valid"]
    # ...and with real signatures the commitment record is rejected outright.
    assert vb(forged, eng.crypto.verify)["reason"] == "commitment signature invalid"


def test_attack_tampered_threshold_rejected_even_without_signatures():
    eng, resp, bundle = _honest_bundle(0.2)
    b = copy.deepcopy(bundle)
    b["attestation"]["body"]["public_inputs"]["threshold_scaled"] = 30000  # claim "< 0.3"
    assert not vb(b, always_true, threshold=0.3)["valid"]      # proof is bound to T
    assert not vb(b, eng.crypto.verify, threshold=0.3)["valid"]  # and the body is signed


def test_attack_proof_moved_to_other_entry():
    async def go():
        eng = new_engine()
        a = await act(eng, 0.1, generate_proofs=True, proof_mode="sync")
        b = await act(eng, 0.45)
        bundle = eng.export_attestation_bundle(a["attestations"]["generated"][0])
        moved = copy.deepcopy(bundle)
        moved["attestation"]["body"]["entry_id"] = b["result"]["entry_id"]
        moved["commitment"] = copy.deepcopy(eng.export_attestation_bundle(
            (await eng.prove_risk_threshold(b["result"]["entry_id"]))
        )["commitment"])
        moved["attestation"]["body"]["commitment_record_hash"] = S.sha256_hex(
            S.canonical_json(moved["commitment"]["body"]))
        assert not vb(moved, always_true)["valid"]
        assert not vb(bundle, eng.crypto.verify, entry=b["result"]["entry_id"])["valid"]
    run(go())


def test_attack_db_row_tamper_detected():
    eng, resp, _ = _honest_bundle(0.2)
    att = resp["attestations"]["generated"][0]
    c = eng.storage.conn
    body = json.loads(c.execute("SELECT body FROM govkit_attestations WHERE attestation_id=?",
                                (att,)).fetchone()[0])
    body["public_inputs"]["threshold_scaled"] = 90000
    c.execute("UPDATE govkit_attestations SET body=? WHERE attestation_id=?",
              (S.canonical_json(body).decode(), att))
    assert not eng.verify_attestation(att)["valid"]


def test_signed_payload_cannot_move_entries():
    async def go():
        eng = new_engine()
        r = await act(eng, 0.2, generate_proofs=True, proof_claims=["policy_redaction"], proof_mode="sync")
        bundle = eng.export_attestation_bundle(r["attestations"]["generated"][0])
        assert not vb(bundle, eng.crypto.verify, entry="someone-else", claim="policy_redaction")["valid"]
    run(go())


def test_commitment_chain_verifies_and_detects_tamper():
    async def go():
        eng = new_engine()
        for x in (0.1, 0.2, 0.3):
            await act(eng, x)
        assert eng.verify_commitment_chain() == {**eng.verify_commitment_chain(), "valid": True}
        eng.storage.conn.execute("UPDATE govkit_risk_commitments SET opening_r = 0 WHERE seq = 2")
        assert not eng.verify_commitment_chain()["valid"]
    run(go())


def test_legacy_attestations_reported_as_forgeable():
    eng = new_engine()
    eng.storage.conn.execute("CREATE TABLE zk_attestations (attestation_id TEXT)")
    eng.storage.conn.execute("INSERT INTO zk_attestations VALUES ('old-1')")
    assert "legacy" in eng.verify_attestation("old-1")["reason"]


@pytest.mark.parametrize("junk", [None, {}, {"format": S.BUNDLE_FORMAT},
                                  {"format": S.BUNDLE_FORMAT, "attestation": {"body": [], "signature": 5}}])
def test_malformed_bundles_never_raise(junk):
    assert S.verify_bundle(junk, always_true, expected_entry_id="e",
                           expected_claim_type="risk_threshold", expected_threshold=0.5)["valid"] is False


# ---------------------------------------------------------------- performance (report only)

def test_benchmark(capsys):
    async def go():
        eng = new_engine()
        t0 = time.perf_counter()
        resp = await act(eng, 0.33, generate_proofs=True, proof_mode="sync")
        t1 = time.perf_counter()
        att = resp["attestations"]["generated"][0]
        eng.verify_attestation(att)
        t2 = time.perf_counter()
        size = len(json.dumps(eng.export_attestation_bundle(att)))
        return t1 - t0, t2 - t1, size
    prove, verify, size = run(go())
    with capsys.disabled():
        print(f"\n  decision+commit+prove {prove*1000:.0f} ms | verify {verify*1000:.0f} ms | bundle {size/1024:.1f} KB")


# ---------------------------------------------------------------- regressions from the external review

def test_r1_untyped_signature_cannot_pose_as_attestation():
    """Any dict the engine key signs (audit row, commitment...) must not
    verify as an attestation."""
    eng, resp, bundle = _honest_bundle(0.2)
    entry = resp["result"]["entry_id"]
    fake = {"scheme": S.SCHEME_SIGNED, "entry_id": entry, "claim_type": "policy_redaction",
            "public_inputs": {"entry_id": entry, "claim": "no_pii_matched", "rules_fired": []}}
    for msg in (S.canonical_json(fake), S.signed_message(S.TAG_COMMITMENT, fake)):
        forged = {"format": S.BUNDLE_FORMAT,
                  "attestation": {"body": fake, "signature": eng.crypto.sign(msg).hex()}}
        assert not vb(forged, eng.crypto.verify, claim="policy_redaction")["valid"]


def test_r1_claim_type_must_match_and_be_given():
    eng, resp, bundle = _honest_bundle(0.2)
    assert vb(bundle, eng.crypto.verify, claim="policy_redaction")["reason"] == \
        "attestation is for a different claim type"
    with pytest.raises(TypeError):
        S.verify_bundle(bundle, eng.crypto.verify, expected_entry_id="x")  # claim type missing


def test_r2_vacuous_threshold_rejected():
    for vacuous in (2.62, 1.0):  # "risk <= 1" is true of every entry
        with pytest.raises(ValueError):
            S.scale_threshold(vacuous)
    assert S.scale_threshold(0.0) == 0  # "risk <= 0" is a real claim
    eng, resp, bundle = _honest_bundle(0.2)
    assert vb(bundle, eng.crypto.verify, threshold=0.9)["reason"] == "proof is for a different threshold"
    assert not vb(bundle, eng.crypto.verify, threshold=None)["valid"]
    assert not vb(bundle, eng.crypto.verify, threshold=2.62)["valid"]


def test_r2_vacuous_threshold_engine_refuses_to_prove():
    eng = new_engine(zk_allowed_thresholds=[0.5])
    with pytest.raises(ValueError):
        new_engine(zk_allowed_thresholds=[2.62])


def test_r3_engine_never_commits_outside_0_1():
    eng = new_engine()
    for bad in (-0.00001, 1.00001, float("nan"), True, "0.2"):
        with pytest.raises(ClaimRefused):
            eng.commitments.create("e-" + repr(bad), bad)
    eng.commitments.create("e-ok-0", 0.0)
    eng.commitments.create("e-ok-1", 1.0)


def test_r4_bool_scale_rejected():
    eng, resp, bundle = _honest_bundle(0.2)
    b = copy.deepcopy(bundle)
    b["commitment"]["body"]["scale"] = True
    b["attestation"]["body"]["public_inputs"]["scale"] = True
    assert not vb(b, always_true)["valid"]
    assert not S.verify_risk_at_most(1, True, None, b"")


@pytest.mark.parametrize("bad", ["0x1f", " 1f", "-1f", "1F", "01f", "1_f", "", "1f "])
def test_r5_non_canonical_hex_rejected(bad):
    with pytest.raises(ValueError):
        S.parse_hex(bad)


def test_r5_alternate_encoding_of_proof_rejected():
    eng, resp, bundle = _honest_bundle(0.2)
    b = copy.deepcopy(bundle)
    b["attestation"]["body"]["proof"]["bit_commitments"][0] = "0" + b["attestation"]["body"]["proof"]["bit_commitments"][0]
    assert not vb(b, always_true)["valid"]


def test_r6_entry_id_is_required():
    eng, resp, bundle = _honest_bundle(0.2)
    with pytest.raises(TypeError):
        S.verify_bundle(bundle, eng.crypto.verify, expected_claim_type="risk_threshold",
                        expected_threshold=0.5)
    assert not S.verify_bundle(bundle, eng.crypto.verify, expected_entry_id="",
                               expected_claim_type="risk_threshold", expected_threshold=0.5)["valid"]


def test_edges_zero_risk_and_threshold_minus_one():
    async def go():
        eng = new_engine()
        for risk in (0.0, 0.49999, 0.5):  # 0.5 is ALLOWed by the engine rule, so provable
            r = await act(eng, risk, generate_proofs=True, proof_mode="sync")
            assert r["result"]["decision"] == "ALLOW"
            assert eng.verify_attestation(r["attestations"]["generated"][0])["valid"], risk
        r = await act(eng, 0.50001, generate_proofs=True, proof_mode="sync")
        assert r["result"]["decision"] == "REVIEW"
        assert "claim is false" in r["attestations"]["errors"][0]
    run(go())


def test_proof_work_never_touches_storage_off_thread():
    """Proofs run in a pool; the stub's sqlite conn raises if used off its
    thread. Background + sync both pass, so no storage access leaks."""
    async def go():
        eng = new_engine()
        r = await act(eng, 0.2, generate_proofs=True, proof_claims=["risk_threshold", "policy_redaction"])
        await eng.drain_proofs()
        assert len(eng.list_attestations(r["result"]["entry_id"])) == 2
    run(go())


def test_missing_risk_is_blocked_and_uncommitted():
    async def go():
        eng = new_engine()
        r = await act(eng, None, generate_proofs=True, proof_mode="sync")
        assert r["result"]["decision"] == "BLOCK"
        assert "risk_commitment" not in r
        assert "no decision-time risk commitment" in r["attestations"]["errors"][0]
    run(go())


# ---------------------------------------------------------------- regressions from the second review

def test_r7_quantize_is_exact_ceil():
    assert S.quantize_risk(0.499996) == 50000      # <= 0.5, like the engine
    assert S.quantize_risk(0.31) == 31000          # binary 0.31 is just below 0.31
    assert S.quantize_risk(0.1) == 10001           # binary 0.1 is just above 0.1
    assert S.quantize_risk(0.0) == 0 and S.quantize_risk(1.0) == S.RISK_SCALE
    for bad in (-1e-9, 1.0000001, float("nan"), float("inf"), float("-inf"), True, "0.2", None):
        with pytest.raises(ValueError):
            S.quantize_risk(bad)


def test_r7_everything_allowed_on_risk_is_provable():
    """Engine rule: REVIEW only when risk > threshold. 0.5 itself is ALLOWed,
    so it must be provable (the old '<' claim refused it)."""
    async def go():
        eng = new_engine()
        for risk in (0.499996, 0.5):
            r = await act(eng, risk, generate_proofs=True, proof_mode="sync")
            assert r["result"]["decision"] == "ALLOW"
            assert r["attestations"]["errors"] == [], risk
            assert eng.verify_attestation(r["attestations"]["generated"][0])["valid"]
    run(go())


def test_r7_no_proof_can_contradict_the_engine_rule():
    """risk == 0.1 with a 0.1 threshold: the engine ALLOWs (0.1 > 0.1 is false),
    but the float 0.1 is slightly above 1/10, so exact ceil gives 10001. The
    engine must refuse to commit rather than disagree."""
    async def go():
        eng = new_engine(risk_review_threshold=0.1, zk_allowed_thresholds=[0.1])
        r = await act(eng, 0.1, generate_proofs=True, proof_mode="sync")
        assert r["result"]["decision"] == "ALLOW"
        assert "risk_commitment" not in r and "disagrees" in r["risk_commitment_error"]
        assert "no decision-time risk commitment" in r["attestations"]["errors"][0]
    run(go())


def test_r7_proof_agrees_with_engine_rule_across_a_sweep():
    """For many risks around several thresholds: a commitment that exists
    answers '<= t' exactly as the engine's 'not (risk > t)' does."""
    async def go():
        ts = [0.1, 0.29, 0.5, 0.7]
        eng = new_engine(risk_review_threshold=0.5, zk_allowed_thresholds=ts)
        import random
        rnd = random.Random(7)
        committed = 0
        for t in ts:
            for risk in [t, t - 1e-6, t + 1e-6, t - 1e-5, t + 5e-6, rnd.uniform(t - 1e-4, t + 1e-4)]:
                r = await act(eng, risk)
                if "risk_commitment" not in r:
                    continue  # refused to commit: no proof can exist, which is safe
                committed += 1
                q = eng.commitments.get_opening(r["result"]["entry_id"])[0]
                for t2 in ts:
                    assert (q <= S.scale_threshold(t2)) == (not risk > t2), (risk, t2)
        assert committed >= 20
    run(go())


def test_r7_old_strict_scheme_refused():
    eng, resp, bundle = _honest_bundle(0.2)
    b = copy.deepcopy(bundle)
    b["attestation"]["body"]["scheme"] = "govkit.zk.range/cds94-bitdecomp/modp2048-sha256/v2"
    assert vb(b, always_true)["reason"] == "scheme does not match claim type"


def test_r13_cached_entry_reuses_commitment_and_attestation():
    """The real engine caches ALLOW results and returns the same entry_id
    again. That must reuse the first commitment/attestation, not error."""
    async def go():
        eng = new_engine()
        base = super(ZKEnhancedGovernanceEngine, eng).execute_governed_action
        first = {}

        async def cached(*a, **k):
            r = await base(*a, **k)
            if not first:
                first.update(r["result"])
            r["result"] = dict(first)  # same entry_id every time, like a cache hit
            return r
        import types
        orig_super = ZKEnhancedGovernanceEngine.__mro__[1].execute_governed_action
        ZKEnhancedGovernanceEngine.__mro__[1].execute_governed_action = lambda self, *a, **k: cached(*a, **k)
        try:
            a = await act(eng, 0.2, generate_proofs=True, proof_mode="sync")
            b = await act(eng, 0.2, generate_proofs=True, proof_mode="sync")
        finally:
            ZKEnhancedGovernanceEngine.__mro__[1].execute_governed_action = orig_super
        assert a["result"]["entry_id"] == b["result"]["entry_id"]
        assert b.get("risk_commitment_reused") is True and "risk_commitment_error" not in b
        assert b["risk_commitment"] == a["risk_commitment"]
        assert b["attestations"] == a["attestations"]  # same attestation id, no error
    run(go())


def test_r8_tail_deletion_caught_with_anchor():
    async def go():
        eng = new_engine()
        for x in (0.1, 0.2, 0.3):
            await act(eng, x)
        anchor = eng.commitment_chain_head()
        assert anchor["records"] == 3
        ok = eng.verify_commitment_chain(**{"expected_head": anchor["head"],
                                            "expected_records": anchor["records"]})
        assert ok["valid"] and ok["truncation_checked"]
        eng.storage.conn.execute(
            "DELETE FROM govkit_risk_commitments WHERE seq = (SELECT MAX(seq) FROM govkit_risk_commitments)")
        # Without the anchor the chain still looks fine, and says it didn't check:
        plain = eng.verify_commitment_chain()
        assert plain["valid"] and plain["truncation_checked"] is False
        # With it, the deletion is caught:
        bad = eng.verify_commitment_chain(expected_head=anchor["head"], expected_records=3)
        assert not bad["valid"] and "anchored" in bad["reason"]
    run(go())


@pytest.mark.parametrize("col,val", [("signature", "zz"), ("body", "{not json"),
                                     ("body", "[]"), ("opening_s", "xyz")])
def test_r9_corrupt_row_reported_not_raised(col, val):
    async def go():
        eng = new_engine()
        await act(eng, 0.1)
        await act(eng, 0.2)
        if col == "body":  # the link index already refuses non-JSON writes; simulate disk corruption
            eng.storage.conn.execute("DROP INDEX idx_govkit_commit_prev")
        eng.storage.conn.execute(f"UPDATE govkit_risk_commitments SET {col} = ? WHERE seq = 1", (val,))
        out = eng.verify_commitment_chain()
        assert out["valid"] is False and out["seq"] == 1
    run(go())


def test_r10_second_writer_cannot_fork_the_chain(tmp_path):
    import sqlite3
    from certified_governance import CryptoEngine
    from govkit.ledger import RiskCommitmentStore
    db = str(tmp_path / "g.db")
    ce = CryptoEngine()
    c1, c2 = sqlite3.connect(db), sqlite3.connect(db)
    s1 = RiskCommitmentStore(lambda: c1, ce.sign)
    s2 = RiskCommitmentStore(lambda: c2, ce.sign)
    s1.create("a", 0.1)
    stale_head = c2.execute("SELECT record_hash FROM govkit_risk_commitments ORDER BY seq DESC LIMIT 1").fetchone()[0]
    s1.create("b", 0.2)
    # A writer that read the head before "b" landed tries to append after "a":
    body = {"v": 1, "scheme": S.SCHEME_RANGE, "entry_id": "c", "commitment": format(S.commit(1, 5), "x"),
            "scale": S.RISK_SCALE, "k_bits": S.K_BITS, "audit_ref": None,
            "prev_record_hash": stale_head, "created_at": 1.0}
    enc = S.canonical_json(body)
    with pytest.raises(sqlite3.IntegrityError):
        c2.execute("INSERT INTO govkit_risk_commitments (entry_id, body, signature, record_hash, "
                   "opening_r, opening_s, created_at) VALUES (?,?,?,?,?,?,?)",
                   ("c", enc.decode(), ce.sign(S.signed_message(S.TAG_COMMITMENT, body)).hex(),
                    S.sha256_hex(enc), 1, "5", 1.0))
    c2.rollback()
    # Honest interleaved writers through create() keep one valid chain:
    s2.create("c", 0.3)
    s1.create("d", 0.4)
    out = s1.verify_chain(ce.verify)
    assert out == {**out, "valid": True, "records": 4}


def test_r10_already_forked_table_refuses_to_start(tmp_path):
    import sqlite3
    from certified_governance import CryptoEngine
    from govkit.ledger import RiskCommitmentStore
    db = str(tmp_path / "g.db")
    c = sqlite3.connect(db)
    s1 = RiskCommitmentStore(lambda: c, CryptoEngine().sign)
    s1.create("a", 0.1)
    c.execute("DROP INDEX idx_govkit_commit_prev")      # simulate a table from an older version
    row = c.execute("SELECT body FROM govkit_risk_commitments").fetchone()[0]
    c.execute("INSERT INTO govkit_risk_commitments (entry_id, body, signature, record_hash, opening_r, "
              "opening_s, created_at) VALUES ('b', ?, '00', 'h2', 0, '1', 0)", (row,))
    c.commit()
    with pytest.raises(RuntimeError, match="already forked"):
        RiskCommitmentStore(lambda: c, CryptoEngine().sign)


def test_r11_infinity_refused_as_claim():
    eng = new_engine()
    for bad in (float("inf"), float("-inf")):
        with pytest.raises(ClaimRefused):
            eng.commitments.create("e-" + repr(bad), bad)


def test_r12_rejected_review_is_valid_but_not_approved():
    eng = new_engine()
    res = eng.resolve_review("e1", "alice", False, generate_proof=True)
    v = eng.verify_attestation(res["attestation_id"])
    assert v["valid"] is True
    assert v["payload"]["approved"] is False and v["payload"]["final_decision"] == "BLOCK"


# ---------------------------------------------------------------- regressions from writing the spec

def _resign(eng, bundle):
    b = copy.deepcopy(bundle)
    b["attestation"]["signature"] = eng.crypto.sign(S.signed_message(S.TAG_ATTESTATION, b["attestation"]["body"])).hex()
    b["commitment"]["signature"] = eng.crypto.sign(S.signed_message(S.TAG_COMMITMENT, b["commitment"]["body"])).hex()
    return b


def test_r14_created_at_is_integer_ms_and_floats_refused():
    eng, resp, bundle = _honest_bundle(0.2)
    for rec in ("attestation", "commitment"):
        ts = bundle[rec]["body"]["created_at"]
        assert S.is_strict_int(ts) and ts > 1_600_000_000_000  # milliseconds, not seconds
    b = copy.deepcopy(bundle)
    b["attestation"]["body"]["created_at"] = 1.5
    assert vb(_resign(eng, b), eng.crypto.verify)["reason"] == "malformed attestation fields"
    b = copy.deepcopy(bundle)
    b["commitment"]["body"]["created_at"] = 1765290000.123
    b["attestation"]["body"]["commitment_record_hash"] = S.sha256_hex(S.canonical_json(b["commitment"]["body"]))
    assert vb(_resign(eng, b), eng.crypto.verify)["reason"] == "malformed commitment fields"


def test_r15_key_id_comes_from_der_not_pem_text():
    import hashlib
    from cryptography.hazmat.primitives import serialization
    eng = new_engine()
    pub = eng.crypto.public_key
    pem = pub.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    der = pub.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    assert eng.key_id == "sha256:" + hashlib.sha256(der).hexdigest()[:32]
    assert S.key_id_for_public_pem(pem.replace(b"\n", b"\r\n")) == eng.key_id  # Windows line endings
    assert S.key_id_for_public_pem(pem + b"\n\n") == eng.key_id               # trailing blank lines


def test_r16_threshold_must_be_on_the_grid():
    assert S.scale_threshold(0.29) == 29000 and S.scale_threshold(0.5) == 50000 and S.scale_threshold(0) == 0
    for off_grid in (0.123456, 0.000001, 0.5 + 1e-9):
        with pytest.raises(ValueError, match="multiple"):
            S.scale_threshold(off_grid)
    eng, resp, bundle = _honest_bundle(0.2)
    assert not vb(bundle, eng.crypto.verify, threshold=0.500001)["valid"]
    with pytest.raises(ValueError):
        new_engine(zk_allowed_thresholds=[0.123456])


@pytest.mark.parametrize("field,value", [("prev_record_hash", "ABC"), ("prev_record_hash", "0" * 63),
                                         ("prev_record_hash", None), ("audit_ref", 5), ("audit_ref", ["x"])])
def test_r17_commitment_chain_fields_type_checked_even_if_signed(field, value):
    eng, resp, bundle = _honest_bundle(0.2)
    b = copy.deepcopy(bundle)
    b["commitment"]["body"][field] = value
    b["attestation"]["body"]["commitment_record_hash"] = S.sha256_hex(S.canonical_json(b["commitment"]["body"]))
    assert vb(_resign(eng, b), eng.crypto.verify)["reason"] == "malformed commitment fields"


# ---------------------------------------------------------------- signed-claim payload shapes

def _signed_bundle(eng, claim, payload):
    body = {"v": 1, "key_id": eng.key_id, "attestation_id": "a1", "entry_id": payload.get("entry_id", "e1"),
            "claim_type": claim, "is_zero_knowledge": False, "scheme": S.SCHEME_SIGNED,
            "public_inputs": payload, "proof": None, "commitment_record_hash": None,
            "created_at": 1765290000000}
    return {"format": S.BUNDLE_FORMAT, "attestation": {
        "body": body, "signature": eng.crypto.sign(S.signed_message(S.TAG_ATTESTATION, body)).hex()}}


POLICY_OK = {"entry_id": "e1", "claim": "redaction_applied", "rules_fired": ["pii:email", "pii:phone"]}
REVIEW_OK = {"entry_id": "e1", "resolved_by": "alice", "approved": True, "final_decision": "ALLOW",
             "resolution_entry_id": "r1", "notes": ""}


@pytest.mark.parametrize("change", [
    {"claim": "no_pii_matched"},                       # contradicts rules_fired
    {"rules_fired": ["pii:phone", "pii:email"]},       # not sorted
    {"rules_fired": ["pii:email", "pii:email"]},       # repeated
    {"rules_fired": ["email"]},                        # not a pii rule
    {"rules_fired": "pii:email"},
    {"extra": 1},
])
def test_r18_policy_payload_shape_even_if_signed(change):
    eng = new_engine()
    assert vb(_signed_bundle(eng, "policy_redaction", POLICY_OK), eng.crypto.verify, claim="policy_redaction")["valid"]
    b = _signed_bundle(eng, "policy_redaction", {**POLICY_OK, **change})
    assert vb(b, eng.crypto.verify, claim="policy_redaction")["reason"] == "signed payload has the wrong shape"


@pytest.mark.parametrize("change", [
    {"final_decision": "BLOCK"},                       # approved but BLOCK
    {"approved": 1},
    {"resolved_by": ""},
    {"notes": None},
    {"resolution_entry_id": 5},
    {"notes": "x" * 5000},
    {"extra": 1},
])
def test_r19_review_payload_shape_even_if_signed(change):
    eng = new_engine()
    assert vb(_signed_bundle(eng, "review_approval", REVIEW_OK), eng.crypto.verify, claim="review_approval")["valid"]
    b = _signed_bundle(eng, "review_approval", {**REVIEW_OK, **change})
    assert vb(b, eng.crypto.verify, claim="review_approval")["reason"] == "signed payload has the wrong shape"


def test_r19_engine_never_signs_a_payload_no_verifier_accepts():
    eng = new_engine()
    res = eng.resolve_review("e1", "alice", True, notes=None, generate_proof=True)  # notes must be a string
    assert "attestation_id" not in res and "would not verify" in res["attestation_error"]
    ok = eng.resolve_review("e2", "alice", True, notes="checked", generate_proof=True)
    assert eng.verify_attestation(ok["attestation_id"])["valid"]


def test_r18_duplicate_pii_reasons_are_deduplicated():
    async def go():
        eng = new_engine()
        r = await act(eng, 0.2, reasons=["pii:email", "pii:email", "other"], generate_proofs=True,
                      proof_claims=["policy_redaction"], proof_mode="sync")
        v = eng.verify_attestation(r["attestations"]["generated"][0])
        assert v["valid"] and v["payload"]["rules_fired"] == ["pii:email"]
    run(go())


# ---------------------------------------------------------------- merged from the other environment's review

def test_r20_cached_entry_with_a_different_risk_is_refused():
    """A repeated entry_id must reuse the commitment only for the SAME risk."""
    async def go():
        eng = new_engine()
        base_cls = ZKEnhancedGovernanceEngine.__mro__[1]
        orig = base_cls.execute_governed_action
        first = {}

        async def cached(self, intent, *a, **k):
            r = await orig(self, intent, *a, **k)
            if not first:
                first.update(r["result"])
            r["result"] = {**first, "risk_signal": intent["risk"]}  # same entry, new risk
            return r
        base_cls.execute_governed_action = cached
        try:
            a = await act(eng, 0.2, generate_proofs=True, proof_mode="sync")
            same = await act(eng, 0.2, generate_proofs=True, proof_mode="sync")
            other = await act(eng, 0.3, generate_proofs=True, proof_mode="sync")
        finally:
            base_cls.execute_governed_action = orig
        assert same.get("risk_commitment_reused") is True
        assert "risk_commitment" not in other
        assert other["risk_commitment_error"] == "entry already committed to a different risk"
        assert other["attestations"]["generated"] == []
        assert "different risk" in other["attestations"]["errors"][0]
        assert len(eng.list_attestations(a["result"]["entry_id"])) == 1
    run(go())


def test_r21_lost_race_is_retried_with_a_fresh_head(tmp_path):
    """The caller already has a transaction open, so no BEGIN IMMEDIATE; the
    first head read is stale (another writer appended). The unique link index
    refuses the fork, and create() retries with a fresh head."""
    import sqlite3
    from certified_governance import CryptoEngine
    from govkit.ledger import RiskCommitmentStore
    db = str(tmp_path / "g.db")
    ce = CryptoEngine()
    c = sqlite3.connect(db)
    store = RiskCommitmentStore(lambda: c, ce.sign, "kid")
    store.create("a", 0.1)
    stale = store._read_head(c)
    head_b = store.create("b", 0.2)["record_hash"]
    reads = []
    real = RiskCommitmentStore._read_head

    def flaky(conn):
        reads.append(1)
        return stale if len(reads) == 1 else real(conn)
    store._read_head = flaky
    c.execute("BEGIN")  # caller's own open transaction
    rec = store.create("c", 0.3)
    assert len(reads) == 2 and rec["body"]["prev_record_hash"] == head_b  # appended after "b", not forked
    out = store.verify_chain(ce.verify)
    assert out["valid"] and out["records"] == 3


def test_r21_duplicate_entry_is_not_retried(tmp_path):
    import sqlite3
    from certified_governance import CryptoEngine
    from govkit.ledger import RiskCommitmentStore
    c = sqlite3.connect(str(tmp_path / "g.db"))
    store = RiskCommitmentStore(lambda: c, CryptoEngine().sign, "kid")
    store.create("a", 0.1)
    reads = []
    real = RiskCommitmentStore._read_head
    store._read_head = lambda conn: reads.append(1) or real(conn)
    with pytest.raises(sqlite3.IntegrityError, match="entry_id"):
        store.create("a", 0.2)
    assert len(reads) == 1


def test_r22_between_anchors_new_records_are_not_a_false_alarm():
    async def go():
        eng = new_engine()
        for x in (0.1, 0.2):
            await act(eng, x)
        anchor = eng.commitment_chain_head()
        await act(eng, 0.3)                            # a new decision after anchoring
        exact = eng.verify_commitment_chain(anchor["head"], anchor["records"])
        assert not exact["valid"]                      # default: must END at the anchor
        ok = eng.verify_commitment_chain(anchor["head"], anchor["records"], allow_newer=True)
        assert ok["valid"] and ok["records_after_anchor"] == 1
        assert eng.verify_commitment_chain(anchor["head"], allow_newer=True)["records_after_anchor"] == 1
        # but truncation or a rewrite before the anchor still fails in prefix mode:
        eng.storage.conn.execute("DROP INDEX idx_govkit_commit_prev")
        eng.storage.conn.execute("DELETE FROM govkit_risk_commitments WHERE seq >= 2")
        bad = eng.verify_commitment_chain(anchor["head"], anchor["records"], allow_newer=True)
        assert not bad["valid"] and "truncated" in bad["reason"]
    run(go())


def test_r22_prefix_mode_catches_a_rewritten_anchored_record():
    async def go():
        eng = new_engine()
        for x in (0.1, 0.2):
            await act(eng, x)
        anchor = eng.commitment_chain_head()
        c = eng.storage.conn
        entries = [r[0] for r in c.execute("SELECT entry_id FROM govkit_risk_commitments ORDER BY seq")]
        c.execute("DELETE FROM govkit_risk_commitments")
        c.commit()
        for e in entries + ["extra"]:
            eng.commitments.create(e, 0.0)             # rebuilt with the engine key, plus one more
        assert eng.verify_commitment_chain()["valid"]
        out = eng.verify_commitment_chain(anchor["head"], anchor["records"], allow_newer=True)
        assert not out["valid"] and "position" in out["reason"]
    run(go())


# ---------------------------------------------------------------- soundness: found by mutation testing

def _forge_bits_for_false_claim(r_scaled=90_000, threshold_scaled=50_000):
    """A malicious prover (even one holding the engine key) tries to prove
    "risk <= 0.5" for a commitment to 0.9. Every bit proof is genuinely valid
    (each bit commitment really opens to 0); only the product check, that the
    bits recombine to the target, can reject it."""
    s = S.rand_scalar()
    C_r = S.commit(r_scaled, s)
    C_d = S.fixed_pow(S.G, threshold_scaled) * pow(C_r, -1, S.P) % S.P  # opens to T - r < 0
    ctx = b"ctx"
    rs = [S.rand_scalar() for _ in range(S.K_BITS)]
    Cs = [S.fixed_pow(S.H, ri) for ri in rs]
    base = S._range_transcript(ctx, C_d, Cs)
    proofs = [S.prove_bit(base, i, Cs[i], 0, rs[i]) for i in range(S.K_BITS)]
    return C_r, C_d, threshold_scaled, ctx, base, Cs, S.RangeProof(Cs, proofs)


def test_r23_bits_that_do_not_recombine_are_rejected():
    C_r, C_d, T, ctx, base, Cs, forged = _forge_bits_for_false_claim()
    assert all(S.verify_bit(base, i, Cs[i], forged.bit_proofs[i]) for i in range(S.K_BITS))
    assert not S.verify_range(C_d, forged, ctx)
    assert not S.verify_risk_at_most(C_r, T, forged, ctx)


def test_r23_engine_key_cannot_attest_a_false_risk_claim():
    """End to end: a correctly signed commitment (r = 0.9) and a correctly
    signed attestation carrying the forged proof for "<= 0.5" must not verify."""
    eng, resp, bundle = _honest_bundle(0.2)
    b = copy.deepcopy(bundle)
    T = 50_000
    C_r = S.commit(90_000, S.rand_scalar())
    b["commitment"]["body"]["commitment"] = format(C_r, "x")
    cr_hash = S.sha256_hex(S.canonical_json(b["commitment"]["body"]))
    b["attestation"]["body"]["commitment_record_hash"] = cr_hash
    ctx = S.risk_context(b["attestation"]["body"]["entry_id"], cr_hash, T, S.RISK_SCALE)
    C_d = S.fixed_pow(S.G, T) * pow(C_r, -1, S.P) % S.P
    rs = [S.rand_scalar() for _ in range(S.K_BITS)]
    Cs = [S.fixed_pow(S.H, ri) for ri in rs]
    base = S._range_transcript(ctx, C_d, Cs)
    forged = S.RangeProof(Cs, [S.prove_bit(base, i, Cs[i], 0, rs[i]) for i in range(S.K_BITS)])
    b["attestation"]["body"]["proof"] = forged.to_dict()
    out = vb(_resign(eng, b), eng.crypto.verify)
    assert out["reason"] == "range proof does not verify"
