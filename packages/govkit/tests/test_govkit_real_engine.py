"""govkit against the REAL engine (certified_governance_unified.py).

Run from anywhere: set GOVERNANCE_ENGINE_ROOT to the governance-engine repo
root, or place this file (and govkit/) inside that repo. Uses a temp
database and a temp signing key; the risk score is pinned in the boundary
tests by wrapping signals.risk_signal, so the real decision rule decides.
"""
import asyncio, json, logging, os, sys
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
ROOT = Path(os.environ.get("GOVERNANCE_ENGINE_ROOT", "")) if os.environ.get("GOVERNANCE_ENGINE_ROOT") else None
if ROOT is None:
    ROOT = next((p for p in [HERE, *HERE.parents] if (p / "certified_governance_unified.py").exists()), None)
if ROOT is None:
    pytest.skip("governance-engine repo not found (set GOVERNANCE_ENGINE_ROOT)", allow_module_level=True)
sys.path.insert(0, str(ROOT)); sys.path.insert(0, str(HERE))

import certified_governance_unified as cgu  # noqa: E402
from govkit import security as S  # noqa: E402
from govkit import ledger as L  # noqa: E402

logging.disable(logging.WARNING)
S.warm_up()
INTENT = {"action": "query", "payload": {"text": "hello there"}}


def test_govkit_sits_on_the_unified_engine():
    assert L.CertifiedGovernanceEngine is cgu.CertifiedGovernanceEngine


def make(tmp_path, **cfg):
    eng = L.ZKEnhancedGovernanceEngine({"db_path": str(tmp_path / "g.db"),
                                        "signing_key_path": str(tmp_path / "k.pem"), **cfg})
    return eng, eng.security.generate_token("alice", "user")


def pin_risk(eng, value):
    real = eng.signals.risk_signal
    eng.signals.risk_signal = lambda *a, **k: {**real(*a, **k), "risk_signal": value}


def run(c):
    return asyncio.run(c)


def test_honest_path_bundle_and_both_chains(tmp_path):
    async def go():
        eng, tok = make(tmp_path)
        return eng, await eng.execute_governed_action(INTENT, tok, generate_proofs=True, proof_mode="sync")
    eng, r = run(go())
    res = r["result"]
    assert res["decision"] == "ALLOW" and r["attestations"]["errors"] == []
    att = r["attestations"]["generated"][0]
    assert eng.verify_attestation(att)["valid"]
    bundle = json.loads(json.dumps(eng.export_attestation_bundle(att)))
    out = S.verify_bundle(bundle, eng.crypto.verify, expected_entry_id=res["entry_id"],
                          expected_claim_type="risk_threshold", expected_threshold=0.5)
    assert out["valid"] and out["claim"] == "risk_signal <= threshold"
    head = eng.commitment_chain_head()
    assert eng.verify_commitment_chain(expected_head=head["head"], expected_records=head["records"])["valid"]
    assert eng.storage.verify_chain()["valid"]  # the engine's own audit chain is untouched


def test_commitment_names_its_audit_row(tmp_path):
    async def go():
        eng, tok = make(tmp_path)
        return eng, await eng.execute_governed_action(INTENT, tok)
    eng, r = run(go())
    eid = r["result"]["entry_id"]
    audit_hash = eng.storage.conn.execute("SELECT entry_hash FROM audit_log WHERE id=?", (eid,)).fetchone()[0]
    assert audit_hash and eng.commitments.get_public(eid)["body"]["audit_ref"] == audit_hash


def test_background_mode(tmp_path):
    async def go():
        eng, tok = make(tmp_path)
        rs = [await eng.execute_governed_action({"action": "query", "payload": {"text": f"hi {i}"}},
                                                tok, generate_proofs=True) for i in range(3)]
        await eng.drain_proofs()
        return eng, rs
    eng, rs = run(go())
    for r in rs:
        atts = eng.list_attestations(r["result"]["entry_id"])
        assert len(atts) == 1 and eng.verify_attestation(atts[0]["attestation_id"])["valid"]


@pytest.mark.parametrize("risk,decision,provable", [
    (0.3, "ALLOW", True), (0.499996, "ALLOW", True), (0.5, "ALLOW", True),
    (0.5000001, "REVIEW", False), (0.6, "REVIEW", False)])
def test_proof_exists_exactly_when_risk_allows(tmp_path, risk, decision, provable):
    async def go():
        eng, tok = make(tmp_path)
        pin_risk(eng, risk)
        return await eng.execute_governed_action(INTENT, tok, generate_proofs=True, proof_mode="sync")
    r = run(go())
    assert r["result"]["decision"] == decision
    assert bool(r["attestations"]["generated"]) is provable, r["attestations"]


def test_cached_allow_reuses_commitment_and_attestation(tmp_path):
    async def go():
        eng, tok = make(tmp_path)
        a = await eng.execute_governed_action(INTENT, tok, generate_proofs=True, proof_mode="sync")
        b = await eng.execute_governed_action(INTENT, tok, generate_proofs=True, proof_mode="sync")
        return a, b
    a, b = run(go())
    assert a["result"]["entry_id"] == b["result"]["entry_id"]  # the engine's cache hit
    assert b.get("risk_commitment_reused") is True and "risk_commitment_error" not in b
    assert b["attestations"] == a["attestations"]


def test_review_resolution(tmp_path):
    async def go():
        eng, tok = make(tmp_path)
        pin_risk(eng, 0.6)
        return eng, await eng.execute_governed_action(INTENT, tok)
    eng, r = run(go())
    assert r["result"]["decision"] == "REVIEW"
    res = eng.resolve_review(r["result"]["entry_id"], "bob", True, generate_proof=True)
    v = eng.verify_attestation(res["attestation_id"])
    assert v["valid"] and v["payload"]["approved"] is True


def test_key_id_survives_restart_and_keyring_verifies(tmp_path):
    """Real engine, real persisted key file: a restart keeps the key id, and a
    keyring {key_id: verify} accepts the bundle while a wrong keyring doesn't."""
    async def go():
        eng, tok = make(tmp_path)
        r = await eng.execute_governed_action(INTENT, tok, generate_proofs=True, proof_mode="sync")
        return eng, r
    eng, r = run(go())
    bundle = eng.export_attestation_bundle(r["attestations"]["generated"][0])
    restarted, _ = make(tmp_path)  # same db_path + signing_key_path
    assert restarted.key_id == eng.key_id
    assert bundle["attestation"]["body"]["key_id"] == eng.key_id
    kw = dict(expected_entry_id=r["result"]["entry_id"], expected_claim_type="risk_threshold",
              expected_threshold=0.5)
    assert S.verify_bundle(bundle, {restarted.key_id: restarted.crypto.verify}, **kw)["valid"]
    other = tmp_path / "other"; other.mkdir()
    rotated, _ = make(other)
    assert rotated.key_id != eng.key_id
    assert not S.verify_bundle(bundle, {rotated.key_id: rotated.crypto.verify}, **kw)["valid"]


def test_independent_verifier_agrees_on_real_engine_bundles(tmp_path):
    sys.path.insert(0, str(HERE.parent / "independent_verifier"))
    import govkit_verify_indep as I

    async def go():
        eng, tok = make(tmp_path)
        out = []
        for risk in (0.2, 0.5):
            pin_risk(eng, risk)
            r = await eng.execute_governed_action({"action": "query", "payload": {"text": f"q{risk}"}}, tok,
                                                  generate_proofs=True, proof_mode="sync")
            out.append((eng.export_attestation_bundle(r["attestations"]["generated"][0]), r["result"]["entry_id"]))
        return eng, out
    eng, out = run(go())
    for bundle, eid in out:
        ref = S.verify_bundle(bundle, eng.crypto.verify, expected_entry_id=eid,
                              expected_claim_type="risk_threshold", expected_threshold=0.5)
        ind = I.verify(bundle, eng.crypto.verify, eid, "risk_threshold", 0.5)
        assert ref["valid"] and ref == ind


def test_engine_rule_matches_engine_allows_at_boundaries(tmp_path):
    """Pins the coupling between govkit's consistency guard and the REAL
    engine: with every other gate neutral, the engine's own _decide must say
    ALLOW exactly when security.engine_allows(risk, review_threshold) is true.
    If someone changes the engine's risk rule (say > to >=), this fails and
    the guard must be updated with it."""
    import random
    eng, _ = make(tmp_path)
    t = eng.config["risk_review_threshold"]
    rng = random.Random(5)
    risks = [0.0, t, t - 1e-12, t + 1e-12, t - 1e-6, t + 1e-6, 1.0] + [rng.random() for _ in range(200)]
    risks = [r for r in risks if r <= eng.config["risk_block_threshold"]]  # above it is BLOCK, not REVIEW
    for risk in risks:
        d = eng._decide(policy_hint="ALLOW", policy_reasons=[], risk_signal=risk, anomaly_signal=0.0,
                        flow_utilization=0.0, integrity_signal=0.0, circuit_state="CLOSED",
                        user_rate_exceeded=False, user_id="u", role="user", intent={})
        assert (d == "ALLOW") == S.engine_allows(risk, t), (risk, d)
        assert d in ("ALLOW", "REVIEW")
