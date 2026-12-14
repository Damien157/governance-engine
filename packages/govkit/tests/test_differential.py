"""Differential tests: the reference verifier and the independent verifier
(written from the spec, no shared code) must agree on every input."""
import asyncio
import copy
import json
import os
import random
import sys
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE / "stub"))
sys.path.insert(0, str(HERE.parent))
sys.path.insert(0, str(HERE.parent / "independent_verifier"))

from govkit import security as S  # noqa: E402
from govkit.ledger import ZKEnhancedGovernanceEngine  # noqa: E402
import govkit_verify_indep as I  # noqa: E402

S.warm_up()
FUZZ_SIGNED = int(os.environ.get("GOVKIT_DIFF_FUZZ_SIGNED", "400"))
FUZZ_UNSIGNED = int(os.environ.get("GOVKIT_DIFF_FUZZ_UNSIGNED", "120"))


def always_true(_m, _s):
    return True


def both(bundle, verify, entry, claim, threshold):
    ref = S.verify_bundle(bundle, verify, expected_entry_id=entry,
                          expected_claim_type=claim, expected_threshold=threshold)
    ind = I.verify(bundle, verify, entry, claim, threshold)
    return ref, ind


@pytest.fixture(scope="module")
def bundles():
    async def go():
        eng = ZKEnhancedGovernanceEngine({"zk_allowed_thresholds": [0.5, 0.7]})
        out = []
        for risk, t in [(0.0, 0.5), (0.31, 0.5), (0.5, 0.5), (0.69, 0.7), (0.1, 0.7)]:
            r = await eng.execute_governed_action({"risk": risk, "reasons": ["pii:email"]}, "tok",
                                                  generate_proofs=True, proof_mode="sync",
                                                  proof_claims=["risk_threshold", "policy_redaction"],
                                                  risk_threshold=t)
            ids = r["attestations"]["generated"]
            assert len(ids) == 2, r["attestations"]
            eid = r["result"]["entry_id"]
            out.append((eng.export_attestation_bundle(ids[0]), eid, "risk_threshold", t))
            out.append((eng.export_attestation_bundle(ids[1]), eid, "policy_redaction", None))
        rv = eng.resolve_review("rev-entry", "alice", False, generate_proof=True)
        out.append((eng.export_attestation_bundle(rv["attestation_id"]), "rev-entry", "review_approval", None))
        return eng, out
    return asyncio.run(go())


def test_canonical_json_matches_on_random_values():
    rng = random.Random(11)
    alphabet = ['a', 'Z', '"', '\\', '\n', '\t', '\x00', '\x1f', '\x7f', 'é', ' ', '퟿',
                '\U0001f600', '/', ' ']

    def rand_val(d=0):
        k = rng.randrange(7 if d < 4 else 4)
        if k == 0:
            return rng.choice([None, True, False])
        if k == 1:
            return rng.choice([0, -1, 2 ** 70, rng.randrange(-10 ** 9, 10 ** 9)])
        if k == 2:
            return rng.choice([0.1, -2.5, 1e-7, 1e22, 123456.789, 5e-324])
        if k == 3:
            return "".join(rng.choice(alphabet) for _ in range(rng.randrange(6)))
        if k == 4:
            return [rand_val(d + 1) for _ in range(rng.randrange(4))]
        return {"".join(rng.choice(alphabet) for _ in range(rng.randrange(1, 4))): rand_val(d + 1)
                for _ in range(rng.randrange(4))}
    for _ in range(3000):
        v = rand_val()
        assert I.cbytes(v) == S.canonical_json(v), v


def test_honest_bundles_agree(bundles):
    eng, items = bundles
    for b, eid, claim, t in items:
        ref, ind = both(b, eng.crypto.verify, eid, claim, t)
        assert ref["valid"] and ref == ind, (claim, ref, ind)
        # and the keyring form
        ref, ind = both(b, {eng.key_id: eng.crypto.verify}, eid, claim, t)
        assert ref["valid"] and ref == ind


def _paths(obj, prefix=()):
    yield prefix, obj
    if isinstance(obj, dict):
        for k, v in obj.items():
            yield from _paths(v, prefix + (k,))
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            yield from _paths(v, prefix + (i,))


def _mutate(rng, v):
    if isinstance(v, str) and v:
        i = rng.randrange(len(v))
        return rng.choice([v[:i] + rng.choice("0123456789abcdefA ") + v[i + 1:], v[:i] + v[i + 1:],
                           "0" + v, v.upper(), v + " ", v + v[-1]])
    if isinstance(v, bool):
        return not v
    if isinstance(v, int):
        return rng.choice([v + 1, v - 1, -v, 0, True, float(v), str(v), 1 << 600])
    if isinstance(v, float):
        return rng.choice([v + 1e-9, -v, int(v)])
    if isinstance(v, list):
        return rng.choice([v[:-1], v + v[-1:], list(reversed(v)), [], {}]) if v else [0]
    if isinstance(v, dict):
        return rng.choice([[], None, {}, {**v, "extra": 1}])
    return rng.choice([0, "", [], {}, True])


def _fuzz(items, verify, rng, n, prefixes):
    disagreements, valid_mutants, ran = [], [], 0
    for _ in range(n):
        b0, eid, claim, t = rng.choice(items)
        targets = [p for p, _ in _paths(b0) if p and any(p[:len(x)] == x for x in prefixes)]
        if not targets:
            continue
        b = copy.deepcopy(b0)
        path = rng.choice(targets)
        obj = b
        for k in path[:-1]:
            obj = obj[k]
        try:
            if rng.random() < 0.15:
                del obj[path[-1]]
            else:
                obj[path[-1]] = _mutate(rng, obj[path[-1]])
        except Exception:
            continue
        if b == b0:
            continue
        # sometimes also perturb what the caller expects
        if rng.random() < 0.1:
            t = rng.choice([0.4, 0.5, 0.7, 1.0, 0.123456, None, True])
        ref, ind = both(b, verify, eid, claim, t)
        ran += 1
        if ref["valid"] != ind["valid"] or ref.get("reason") != ind.get("reason"):
            disagreements.append((path, ref, ind))
        if ref["valid"]:
            valid_mutants.append(path)
    return disagreements, valid_mutants, ran


def test_fuzz_with_real_signatures_agree(bundles):
    eng, items = bundles
    dis, valid, ran = _fuzz(items, eng.crypto.verify, random.Random(21), FUZZ_SIGNED, [()])
    assert ran > FUZZ_SIGNED * 0.7
    assert dis == [], dis[:3]
    assert valid == [], valid[:5]


def test_fuzz_without_signatures_agree_on_the_maths(bundles):
    """Signatures off: every change to the proof, commitment, links or public
    inputs must be judged the same way by both verifiers."""
    eng, items = bundles
    risk_items = [x for x in items if x[2] == "risk_threshold"]
    prefixes = [("attestation", "body", "proof"), ("attestation", "body", "public_inputs"),
                ("attestation", "body", "commitment_record_hash"), ("commitment", "body")]
    dis, _, ran = _fuzz(risk_items, always_true, random.Random(22), FUZZ_UNSIGNED, prefixes)
    assert ran > FUZZ_UNSIGNED * 0.7
    assert dis == [], dis[:3]


def test_vectors_agree():
    V = json.loads((HERE.parent / "vectors" / "govkit_v3_vectors.json").read_text())
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import padding
    pub = serialization.load_pem_public_key(V["test_key"]["public_pem"].encode())
    pss = padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH)

    def vf(m, s):
        try:
            pub.verify(s, m, pss, hashes.SHA256())
            return True
        except Exception:
            return False
    for case in [V["valid"], *V["valid_signed"], *V["invalid"]]:
        vi = case["verify_inputs"]
        ref, ind = both(case["bundle"], vf, vi["expected_entry_id"], vi["expected_claim_type"],
                        vi["expected_threshold"])
        assert ref == ind, (case.get("name"), ref, ind)


def test_signed_payload_shapes_agree():
    """Signatures off: random payload variants for both signed claim types
    must be judged identically by both verifiers."""
    rng = random.Random(31)
    base = {
        "policy_redaction": {"entry_id": "e1", "claim": "redaction_applied", "rules_fired": ["pii:a", "pii:b"]},
        "review_approval": {"entry_id": "e1", "resolved_by": "alice", "approved": False,
                            "final_decision": "BLOCK", "resolution_entry_id": None, "notes": "n"},
    }
    values = [None, True, False, 0, 1, "", "x", "ALLOW", "BLOCK", "pii:z", "no_pii_matched",
              "redaction_applied", [], ["pii:a"], ["pii:b", "pii:a"], ["pii:a", "pii:a"], {}, "y" * 5000]
    seen_valid = seen_invalid = 0
    for _ in range(2000):
        claim = rng.choice(list(base))
        pl = copy.deepcopy(base[claim])
        for _ in range(rng.randrange(1, 3)):
            k = rng.choice(list(pl) + ["extra"])
            if rng.random() < 0.1 and k in pl:
                del pl[k]
            else:
                pl[k] = rng.choice(values)
        body = {"v": 1, "key_id": "k", "attestation_id": "a", "entry_id": pl.get("entry_id", "e1"),
                "claim_type": claim, "is_zero_knowledge": False, "scheme": S.SCHEME_SIGNED,
                "public_inputs": pl, "proof": None, "commitment_record_hash": None, "created_at": 1}
        b = {"format": S.BUNDLE_FORMAT, "attestation": {"body": body, "signature": "00"}}
        ref, ind = both(b, always_true, body["entry_id"] if isinstance(body["entry_id"], str) and body["entry_id"] else "e1",
                        claim, None)
        assert ref == ind, (pl, ref, ind)
        seen_valid += ref["valid"]
        seen_invalid += not ref["valid"]
    assert seen_valid > 20 and seen_invalid > 500
