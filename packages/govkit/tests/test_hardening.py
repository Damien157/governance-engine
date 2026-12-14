"""PRIMARY hardening suite: the blind spots from the external test review.

1. Randomised mutation fuzzing of real bundles, plus a decision/proof property sweep
2. Signature algorithm substitution (alg fields, HMAC-with-public-key, sloppy verifiers)
3. Version handling (future record versions, bundle formats, schemes)
4. Resource exhaustion (oversized lists, strings, nesting, exponents)
5. Carried over from the retired secondary suite (bad inputs, races, key rotation)
"""
import asyncio
import copy
import hashlib
import hmac
import json
import os
import random
import sys
import time

import pytest

HERE = os.path.dirname(__file__)
sys.path.insert(0, os.path.join(HERE, "stub"))
sys.path.insert(0, os.path.dirname(HERE))

from govkit import security as S  # noqa: E402
from govkit.ledger import ZKEnhancedGovernanceEngine  # noqa: E402

S.warm_up()


def run(coro):
    return asyncio.run(coro)


def always_true(_m, _s):
    return True


def vb(bundle, verify, entry=None, claim="risk_threshold", threshold=0.5):
    try:
        entry = entry or bundle["attestation"]["body"]["entry_id"]
    except Exception:
        entry = "x"
    return S.verify_bundle(bundle, verify, expected_entry_id=entry,
                           expected_claim_type=claim, expected_threshold=threshold)


@pytest.fixture(scope="module")
def honest():
    async def go():
        eng = ZKEnhancedGovernanceEngine({})
        r = await eng.execute_governed_action({"risk": 0.27}, "tok", generate_proofs=True, proof_mode="sync")
        att = r["attestations"]["generated"][0]
        return eng, eng.export_attestation_bundle(att)
    eng, bundle = run(go())
    assert vb(bundle, eng.crypto.verify)["valid"]
    return eng, bundle


def resign(eng, bundle):
    """Re-sign both records with the real engine key: models a record that the
    engine genuinely signed but that this verifier must still reject."""
    b = copy.deepcopy(bundle)
    b["attestation"]["signature"] = eng.crypto.sign(
        S.signed_message(S.TAG_ATTESTATION, b["attestation"]["body"])).hex()
    if "commitment" in b:
        b["commitment"]["signature"] = eng.crypto.sign(
            S.signed_message(S.TAG_COMMITMENT, b["commitment"]["body"])).hex()
    return b


# ============================================================================
# 1. Fuzzing
# ============================================================================

def _paths(obj, prefix=()):
    """Every (path, value) leaf and container in a JSON-like object."""
    yield prefix, obj
    if isinstance(obj, dict):
        for k, v in obj.items():
            yield from _paths(v, prefix + (k,))
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            yield from _paths(v, prefix + (i,))


def _set(obj, path, value):
    for p in path[:-1]:
        obj = obj[p]
    obj[path[-1]] = value


def _delete(obj, path):
    for p in path[:-1]:
        obj = obj[p]
    del obj[path[-1]]


def _mutate(rng, value):
    if isinstance(value, str) and value:
        i = rng.randrange(len(value))
        choice = rng.randrange(6)
        if choice == 0:
            return value[:i] + rng.choice("0123456789abcdef") + value[i + 1:]
        if choice == 1:
            return value[:i] + value[i + 1:]
        if choice == 2:
            return "0" + value
        if choice == 3:
            return value.upper()
        if choice == 4:
            return value + " "
        return int(value, 16) if all(c in "0123456789abcdef" for c in value) else 0
    if isinstance(value, bool):
        return not value
    if isinstance(value, int):
        return rng.choice([value + 1, value - 1, -value, 0, True, float(value), str(value), 1 << 600])
    if isinstance(value, float):
        return rng.choice([value + 1e-9, -value, float("nan"), float("inf"), int(value)])
    if isinstance(value, list):
        return rng.choice([value[:-1], value + value[-1:], list(reversed(value)), [], {}]) if value else [0]
    if isinstance(value, dict):
        return rng.choice([[], None, {}, {**value, "extra": 1}])
    return rng.choice([0, "", [], {}, True])


def _fuzz(honest_bundle, verify, rng, n, prefixes):
    """Apply n random single mutations under the given path prefixes.
    Returns how many mutants were valid (should be 0) and how many ran."""
    targets = [(p, v) for p, v in _paths(honest_bundle)
               if p and any(p[:len(x)] == x for x in prefixes)]
    accepted, ran = [], 0
    base = S.canonical_json(honest_bundle)
    for _ in range(n):
        b = copy.deepcopy(honest_bundle)
        path, value = rng.choice(targets)
        try:
            if rng.random() < 0.15:
                _delete(b, path)
            else:
                _set(b, path, _mutate(rng, value))
        except Exception:
            continue
        try:
            if S.canonical_json(b) == base:
                continue  # mutation was a no-op
        except Exception:
            pass
        out = vb(b, verify, entry=honest_bundle["attestation"]["body"]["entry_id"])
        assert isinstance(out, dict) and "valid" in out  # never raises
        ran += 1
        if out["valid"]:
            accepted.append(path)
    return accepted, ran


def test_fuzz_real_signatures_reject_every_mutation(honest):
    eng, bundle = honest
    accepted, ran = _fuzz(bundle, eng.crypto.verify, random.Random(1), 400, [()])
    assert ran > 300
    assert accepted == [], accepted


def test_fuzz_proof_binding_without_signatures(honest):
    """With signatures switched off, the maths alone must still reject any
    change to the proof, the commitment value, the threshold or the links."""
    eng, bundle = honest
    prefixes = [("attestation", "body", "proof"),
                ("attestation", "body", "public_inputs"),
                ("attestation", "body", "commitment_record_hash"),
                ("attestation", "body", "entry_id"),
                ("commitment", "body", "commitment"),
                ("commitment", "body", "entry_id"),
                ("commitment", "body", "scale"),
                ("commitment", "body", "k_bits")]
    accepted, ran = _fuzz(bundle, always_true, random.Random(2), 400, prefixes)
    assert ran > 300
    assert accepted == [], accepted


def test_property_quantize_only_disagrees_at_exact_float_threshold():
    """Over 20k random (risk, threshold) pairs: ceil-quantization agrees with
    the engine's float rule everywhere except risk == float(t) where the float
    sits above the decimal threshold. Those are the cases the ledger refuses."""
    rng = random.Random(3)
    disagreements = 0
    for _ in range(20000):
        t = rng.randrange(0, S.RISK_SCALE) / S.RISK_SCALE
        risk = rng.choice([t, rng.random(), min(1.0, max(0.0, t + rng.uniform(-3e-5, 3e-5)))])
        q, ts = S.quantize_risk(risk), S.scale_threshold(t)
        if (q <= ts) != S.engine_allows(risk, t):
            disagreements += 1
            assert risk == t, (risk, t)
    assert disagreements > 0  # the edge really exists, so the ledger guard matters


def test_property_end_to_end_proof_exists_iff_allowed():
    """Random risks: a proof is produced exactly when the decision is ALLOW
    (or no commitment exists at all), and every produced proof verifies."""
    rng = random.Random(4)
    async def go():
        eng = ZKEnhancedGovernanceEngine({})
        risks = [rng.random() for _ in range(10)] + [0.5, 0.5 + 1e-12, 0.5 - 1e-12, 0.0, 1.0]
        for risk in risks:
            r = await eng.execute_governed_action({"risk": risk}, "tok",
                                                  generate_proofs=True, proof_mode="sync")
            got = r["attestations"]["generated"]
            if r["result"]["decision"] == "ALLOW" and "risk_commitment" in r:
                assert len(got) == 1, risk
                assert eng.verify_attestation(got[0])["valid"], risk
            else:
                assert got == [], (risk, r["result"]["decision"])
    run(go())


@pytest.mark.parametrize("path", [("proof",), ("proof", "bit_proofs", 0), ("public_inputs",)])
def test_no_unchecked_fields_in_the_proof(honest, path):
    """Found by the fuzzer with signatures off: extra keys in the proof, a
    bit proof or the public inputs were ignored. Now each has one shape."""
    eng, bundle = honest
    b = copy.deepcopy(bundle)
    target = b["attestation"]["body"]
    for k in path:
        target = target[k]
    target["extra"] = 1
    assert not vb(b, always_true)["valid"]


def test_claim_text_is_checked(honest):
    eng, bundle = honest
    b = copy.deepcopy(bundle)
    b["attestation"]["body"]["public_inputs"]["claim"] = "risk_signal < 0.01"
    assert vb(b, always_true)["reason"] == "public inputs state a different claim"


# ============================================================================
# 2. Signature algorithm substitution
# ============================================================================

@pytest.mark.parametrize("where", [(), ("attestation",), ("commitment",)])
def test_alg_fields_anywhere_are_rejected(honest, where):
    """The verifier never takes an algorithm from the bundle (the caller's
    verify function fixes it), and it refuses unsigned extras outright, so
    an 'alg' field can't even ride along."""
    eng, bundle = honest
    b = copy.deepcopy(bundle)
    target = b
    for k in where:
        target = target[k]
    target["alg"] = "none"
    assert not vb(b, eng.crypto.verify)["valid"]


@pytest.mark.parametrize("change", [str.upper, lambda x: x + " ", lambda x: " " + x,
                                    lambda x: x[:2] + " " + x[2:], lambda x: x + "\n"])
def test_signature_has_one_encoding(honest, change):
    """Found by the fuzzer: bytes.fromhex accepted uppercase and whitespace,
    so the same signature verified under several spellings."""
    eng, bundle = honest
    for where in ("attestation", "commitment"):
        b = copy.deepcopy(bundle)
        b[where]["signature"] = change(b[where]["signature"])
        assert not vb(b, eng.crypto.verify)["valid"], where


def test_alg_field_inside_signed_body_breaks_the_signature(honest):
    eng, bundle = honest
    for where in ("attestation", "commitment"):
        b = copy.deepcopy(bundle)
        b[where]["body"]["alg"] = "none"
        assert not vb(b, eng.crypto.verify)["valid"]


def test_hmac_with_public_key_as_secret_rejected(honest):
    """Classic RS256->HS256 confusion: sign with HMAC keyed by the public key."""
    from cryptography.hazmat.primitives import serialization
    eng, bundle = honest
    pub = eng.crypto.public_key.public_bytes(serialization.Encoding.PEM,
                                             serialization.PublicFormat.SubjectPublicKeyInfo)
    b = copy.deepcopy(bundle)
    for where, tag in (("attestation", S.TAG_ATTESTATION), ("commitment", S.TAG_COMMITMENT)):
        msg = S.signed_message(tag, b[where]["body"])
        b[where]["signature"] = hmac.new(pub, msg, hashlib.sha256).hexdigest()
    assert vb(b, eng.crypto.verify)["reason"] == "attestation signature invalid"


@pytest.mark.parametrize("sig", ["", "00", "ff" * 256, "zz"])
def test_empty_or_junk_signatures_rejected(honest, sig):
    eng, bundle = honest
    b = copy.deepcopy(bundle)
    b["attestation"]["signature"] = sig
    assert not vb(b, eng.crypto.verify)["valid"]


@pytest.mark.parametrize("truthy", [1, "yes", [1], object()])
def test_sloppy_verifier_returning_truthy_is_not_trusted(honest, truthy):
    """Only a literal True counts. A verifier that returns 1 or a non-empty
    string (a common bug) must not make forgeries pass."""
    eng, bundle = honest
    assert not vb(bundle, lambda m, s: truthy)["valid"]


def test_keyring_with_unknown_key_id_rejected(honest):
    eng, bundle = honest
    assert not vb(bundle, {"some-other-key": eng.crypto.verify})["valid"]
    assert vb(bundle, {eng.key_id: eng.crypto.verify})["valid"]


# ============================================================================
# 3. Version handling
# ============================================================================

@pytest.mark.parametrize("v", [2, 0, "1", True, None])
def test_future_or_odd_attestation_version_rejected_even_if_signed(honest, v):
    eng, bundle = honest
    b = copy.deepcopy(bundle)
    b["attestation"]["body"]["v"] = v
    assert vb(resign(eng, b), eng.crypto.verify)["reason"] == "unsupported attestation version"


@pytest.mark.parametrize("v", [2, "1", True, None])
def test_future_commitment_version_rejected_even_if_signed(honest, v):
    eng, bundle = honest
    b = copy.deepcopy(bundle)
    b["commitment"]["body"]["v"] = v
    b["attestation"]["body"]["commitment_record_hash"] = S.sha256_hex(S.canonical_json(b["commitment"]["body"]))
    out = vb(resign(eng, b), eng.crypto.verify)
    assert out["reason"] == "unsupported commitment version"


@pytest.mark.parametrize("fmt", ["govkit.zk.bundle/v2", "govkit.zk.bundle/v0", "", None])
def test_unknown_bundle_format_rejected(honest, fmt):
    eng, bundle = honest
    b = copy.deepcopy(bundle)
    b["format"] = fmt
    assert vb(b, eng.crypto.verify)["reason"] == "unknown bundle format"


def test_future_scheme_rejected_even_if_signed(honest):
    eng, bundle = honest
    b = copy.deepcopy(bundle)
    b["attestation"]["body"]["scheme"] = S.SCHEME_RANGE.replace("/v3", "/v4")
    assert vb(resign(eng, b), eng.crypto.verify)["reason"] == "scheme does not match claim type"


def test_commitment_from_another_scheme_rejected_even_if_signed(honest):
    eng, bundle = honest
    b = copy.deepcopy(bundle)
    b["commitment"]["body"]["scheme"] = "govkit.zk.range/cds94-bitdecomp/modp2048-sha256/v2"
    b["attestation"]["body"]["commitment_record_hash"] = S.sha256_hex(S.canonical_json(b["commitment"]["body"]))
    assert vb(resign(eng, b), eng.crypto.verify)["reason"] == "commitment scheme does not match"


# ============================================================================
# 4. Resource exhaustion
# ============================================================================

def _fast(fn, budget):
    t = time.perf_counter()
    out = fn()
    elapsed = time.perf_counter() - t
    assert elapsed < budget, f"took {elapsed:.2f}s (budget {budget}s)"
    return out


def test_million_bit_commitments_rejected_quickly(honest):
    eng, bundle = honest
    b = copy.deepcopy(bundle)
    b["attestation"]["body"]["proof"]["bit_commitments"] = ["1"] * 1_000_000
    out = _fast(lambda: vb(b, always_true), 5.0)
    assert not out["valid"]


def test_huge_hex_string_rejected_quickly(honest):
    eng, bundle = honest
    b = copy.deepcopy(bundle)
    b["commitment"]["body"]["commitment"] = "f" * 5_000_000
    out = _fast(lambda: vb(b, always_true), 3.0)
    assert not out["valid"]
    with pytest.raises(ValueError):
        _fast(lambda: S.parse_hex("1" * 10_000_000), 1.0)


def test_deep_nesting_rejected_not_crashed(honest):
    eng, bundle = honest
    deep = cur = []
    for _ in range(200_000):
        nxt = []
        cur.append(nxt)
        cur = nxt
    b = copy.deepcopy(bundle)
    b["attestation"]["body"]["public_inputs"] = {"x": deep}
    out = _fast(lambda: vb(b, eng.crypto.verify), 5.0)
    assert not out["valid"]


def test_huge_exponents_rejected_before_any_modexp():
    """e or z values far above their bounds must be refused before pow()."""
    v, s = 9, S.rand_scalar()
    C = S.commit(v, s)
    pr = S.prove_range(v, s, C, b"ctx")
    base = S._range_transcript(b"ctx", C, pr.bit_commitments)
    p0 = pr.bit_proofs[0]
    for field in ("e0", "e1", "z0", "z1"):
        bad = S.BitProof(**{**p0.__dict__, field: 1 << 2_000_000})
        out = _fast(lambda: S.verify_bit(base, 0, pr.bit_commitments[0], bad), 0.5)
        assert out is False


@pytest.mark.parametrize("t", [1e308, -1e308, float("inf"), float("nan"), 10 ** 400])
def test_absurd_expected_threshold_rejected(honest, t):
    eng, bundle = honest
    out = _fast(lambda: vb(bundle, eng.crypto.verify, threshold=t), 1.0)
    assert not out["valid"]


def test_honest_verify_stays_within_budget(honest):
    eng, bundle = honest
    _fast(lambda: vb(bundle, eng.crypto.verify), 2.0)


# ============================================================================
# 5. Carried over from the retired secondary suite
# ============================================================================

@pytest.mark.parametrize("risk", [-0.2, -1e9, -0.000001, 1.000001, 1 + 2**-52, 1.5, float("nan"),
                                  float("inf"), float("-inf"), True, False, "0.1", None, [0.1]])
def test_bad_risk_is_blocked_never_allowed_never_raises(risk):
    async def go():
        eng = ZKEnhancedGovernanceEngine({})
        r = await eng.execute_governed_action({"risk": risk}, "tok")
        assert r["result"]["decision"] == "BLOCK"
        assert "risk_commitment" not in r
    run(go())


@pytest.mark.parametrize("t", [2.62, 1.0, -0.5, float("nan"), float("inf"), True, "0.5"])
def test_bad_threshold_fails_at_startup(t):
    with pytest.raises(ValueError):
        ZKEnhancedGovernanceEngine({"risk_review_threshold": t})


def test_two_writers_on_one_file_never_fork(tmp_path):
    """Two connections to one database file, written from racing threads."""
    import sqlite3
    import threading
    from certified_governance import CryptoEngine
    from govkit.ledger import RiskCommitmentStore
    path = str(tmp_path / "gov.db")
    crypto = CryptoEngine()
    RiskCommitmentStore(lambda: sqlite3.connect(path), crypto.sign)
    errors = []

    def writer(tag):
        conn = sqlite3.connect(path, timeout=30)
        store = RiskCommitmentStore(lambda: conn, crypto.sign)
        for i in range(15):
            try:
                store.create(f"{tag}-{i}", 0.1 + i / 100)
            except Exception as e:  # pragma: no cover
                errors.append(repr(e))

    threads = [threading.Thread(target=writer, args=(t,)) for t in "AB"]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert errors == []
    out = RiskCommitmentStore(lambda: sqlite3.connect(path), crypto.sign).verify_chain(crypto.verify)
    assert out["valid"] and out["records"] == 30


def test_key_rotation_and_restart():
    """A restart with the same key keeps its key id; a rotated key gets a new
    one, and old bundles still verify through a keyring."""
    from certified_governance import CryptoEngine
    old_key = CryptoEngine()

    async def make(crypto):
        eng = ZKEnhancedGovernanceEngine({"crypto": crypto})
        r = await eng.execute_governed_action({"risk": 0.2}, "tok", generate_proofs=True, proof_mode="sync")
        return eng, eng.export_attestation_bundle(r["attestations"]["generated"][0])

    eng_a, bundle = run(make(old_key))
    eng_restart = ZKEnhancedGovernanceEngine({"crypto": old_key})
    assert eng_restart.key_id == eng_a.key_id
    assert vb(bundle, eng_restart.crypto.verify)["valid"]  # same key after restart

    eng_new, _ = run(make(CryptoEngine()))
    assert eng_new.key_id != eng_a.key_id
    assert bundle["attestation"]["body"]["key_id"] == eng_a.key_id
    keyring = {eng_a.key_id: old_key.verify, eng_new.key_id: eng_new.crypto.verify}
    assert vb(bundle, keyring)["valid"]
    assert not vb(bundle, {eng_new.key_id: eng_new.crypto.verify})["valid"]
