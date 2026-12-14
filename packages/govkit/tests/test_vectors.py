"""The reference implementation must reproduce the published test vectors."""
import json
import os
import sys
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from govkit import security as S  # noqa: E402

V = json.loads((HERE.parent / "vectors" / "govkit_v3_vectors.json").read_text())
PSS = padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH)
PUB = serialization.load_pem_public_key(V["test_key"]["public_pem"].encode())


def verify(msg, sig):
    try:
        PUB.verify(sig, msg, PSS, hashes.SHA256())
        return True
    except Exception:
        return False


def test_group_constants():
    g = V["group"]
    assert (g["P"], g["Q"], g["G"], g["H"], g["GROUP_ID"]) == (
        format(S.P, "x"), format(S.Q, "x"), format(S.G, "x"), format(S.H, "x"), S.GROUP_ID)


def test_transcript_challenge():
    tv = V["transcript"]
    t = S.Transcript(tv["domain"])
    t.append_int("zero", 0)
    t.append_int("big", S.G)
    t.append_bytes("bytes", bytes.fromhex("616263"))
    assert format(t.challenge(tv["challenge_label"]), "x") == tv["challenge"]


def test_quantisation_and_thresholds():
    for row in V["quantisation"]:
        assert S.quantize_risk(row["risk"]) == row["r"]
    for t, T in V["thresholds"]["accepted"].items():
        assert S.scale_threshold(float(t)) == T
    for t in V["thresholds"]["refused"]:
        with pytest.raises(ValueError):
            S.scale_threshold(t)


def test_key_id_and_proof_regenerate_from_seed():
    assert S.key_id_for_public_der(bytes.fromhex(V["test_key"]["public_der_hex"])) == V["test_key"]["key_id"]
    assert S.key_id_for_public_pem(V["test_key"]["public_pem"].encode()) == V["test_key"]["key_id"]
    rng = S.TestVectorRng(bytes.fromhex(V["rng"]["seed_hex"]))
    c = V["commitment"]
    s = rng(S.Q)
    assert format(s, "x") == c["blinding_s"]
    assert format(S.commit(c["value_r"], s), "x") == c["C"]
    b = V["valid"]["bundle"]
    cbody = b["commitment"]["body"]
    cr_hash = S.sha256_hex(S.canonical_json(cbody))
    T = b["attestation"]["body"]["public_inputs"]["threshold_scaled"]
    proof = S.prove_risk_at_most(c["value_r"], s, int(c["C"], 16), T,
                                 S.risk_context(cbody["entry_id"], cr_hash, T, S.RISK_SCALE), rng)
    assert proof.to_dict() == b["attestation"]["body"]["proof"]
    assert S.sha256_hex(S.canonical_json(proof.to_dict())) == V["proof_sha256"]


def test_valid_vector_verifies():
    out = S.verify_bundle(V["valid"]["bundle"], verify, **V["valid"]["verify_inputs"])
    assert out == V["valid"]["expected"]


@pytest.mark.parametrize("case", V["invalid"], ids=[c["name"] for c in V["invalid"]])
def test_invalid_vectors_fail_with_reference_reason(case):
    out = S.verify_bundle(case["bundle"], verify, **case["verify_inputs"])
    assert out == {"valid": False, "reason": case["reference_reason"]}


@pytest.mark.parametrize("case", V["valid_signed"], ids=[c["verify_inputs"]["expected_claim_type"] for c in V["valid_signed"]])
def test_valid_signed_vectors_verify(case):
    assert S.verify_bundle(case["bundle"], verify, **case["verify_inputs"]) == case["expected"]
