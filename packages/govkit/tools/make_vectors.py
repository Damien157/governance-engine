"""Generate govkit scheme v3 test vectors -> vectors/govkit_v3_vectors.json.

Everything an independent implementation needs to check itself: group
constants, a transcript challenge, a commitment, one complete valid bundle,
and negative bundles with the outcome the reference verifier gives.

TEST ONLY: the signing key below is published and the proof randomness is
seeded, so anyone can recover the hidden value. Never reuse either.

Run from the repo root:  python3 tools/make_vectors.py [--key existing.pem]
Signatures (RSA-PSS) are randomised, so a re-run produces different
signature bytes; the proof, commitment and all other bytes are reproducible
from the seed. Keep the committed file as the reference.
"""
from __future__ import annotations

import argparse
import copy
import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from cryptography.hazmat.primitives import hashes, serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import padding, rsa  # noqa: E402

from govkit import security as S  # noqa: E402

PSS = padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH)
SEED = b"govkit v3 test vector seed 1"
ENTRY = "vector-entry-0001"
RISK = 0.31
THRESHOLD = 0.5
CREATED_MS = 1765290000000


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--key", help="reuse an existing TEST private key PEM")
    ap.add_argument("--out", default=str(ROOT / "vectors" / "govkit_v3_vectors.json"))
    a = ap.parse_args()

    if a.key:
        priv = serialization.load_pem_private_key(Path(a.key).read_bytes(), password=None)
    else:
        priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pub = priv.public_key()
    pub_pem = pub.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    pub_der = pub.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    priv_pem = priv.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                  serialization.NoEncryption())
    key_id = S.key_id_for_public_der(pub_der)

    def sign(tag: bytes, body) -> str:
        return priv.sign(S.signed_message(tag, body), PSS, hashes.SHA256()).hex()

    def verify(msg: bytes, sig: bytes) -> bool:
        try:
            pub.verify(sig, msg, PSS, hashes.SHA256())
            return True
        except Exception:
            return False

    rng = S.TestVectorRng(SEED)

    # --- transcript vector
    t = S.Transcript("govkit/test-vector/transcript")
    t.append_int("zero", 0)
    t.append_int("big", S.G)
    t.append_bytes("bytes", b"abc")
    transcript_challenge = t.challenge("c")

    # --- commitment + bundle
    r = S.quantize_risk(RISK)
    s = rng(S.Q)
    C = S.commit(r, s)
    cbody = {
        "v": 1, "key_id": key_id, "scheme": S.SCHEME_RANGE, "entry_id": ENTRY,
        "commitment": format(C, "x"), "scale": S.RISK_SCALE, "k_bits": S.K_BITS,
        "audit_ref": "vector-audit-row-hash", "prev_record_hash": "0" * 64,
        "created_at": CREATED_MS,
    }
    cr_hash = S.sha256_hex(S.canonical_json(cbody))
    T = S.scale_threshold(THRESHOLD)
    proof = S.prove_risk_at_most(r, s, C, T, S.risk_context(ENTRY, cr_hash, T, S.RISK_SCALE), rng)
    abody = {
        "v": 1, "key_id": key_id, "attestation_id": "vector-attestation-0001",
        "entry_id": ENTRY, "claim_type": "risk_threshold", "is_zero_knowledge": True,
        "scheme": S.SCHEME_RANGE,
        "public_inputs": {"claim": S.RISK_CLAIM_TEXT, "threshold_scaled": T, "scale": S.RISK_SCALE},
        "proof": proof.to_dict(), "commitment_record_hash": cr_hash, "created_at": CREATED_MS + 250,
    }
    bundle = {
        "format": S.BUNDLE_FORMAT,
        "attestation": {"body": abody, "signature": sign(S.TAG_ATTESTATION, abody)},
        "commitment": {"body": cbody, "signature": sign(S.TAG_COMMITMENT, cbody)},
    }
    expect = {"expected_entry_id": ENTRY, "expected_claim_type": "risk_threshold",
              "expected_threshold": THRESHOLD}
    ok = S.verify_bundle(bundle, verify, **expect)
    assert ok["valid"], ok

    # --- negatives: each a full bundle, the verify inputs, and the reference outcome
    def resign(b):
        b["commitment"]["signature"] = sign(S.TAG_COMMITMENT, b["commitment"]["body"])
        b["attestation"]["body"]["commitment_record_hash"] = S.sha256_hex(
            S.canonical_json(b["commitment"]["body"]))
        b["attestation"]["signature"] = sign(S.TAG_ATTESTATION, b["attestation"]["body"])
        return b

    negatives = []

    def neg(name, why, b, **override):
        inputs = {**expect, **override}
        out = S.verify_bundle(b, verify, **inputs)
        assert not out["valid"], name
        negatives.append({"name": name, "why": why, "verify_inputs": inputs,
                          "bundle": b, "expected_valid": False, "reference_reason": out["reason"]})

    b = copy.deepcopy(bundle); b["attestation"]["body"]["public_inputs"]["threshold_scaled"] = 40000
    neg("threshold_tampered", "public input changed after signing", b, expected_threshold=0.4)
    neg("wrong_expected_entry", "valid bundle, but for a different entry", copy.deepcopy(bundle),
        expected_entry_id="vector-entry-9999")
    neg("wrong_expected_threshold", "valid bundle, but the verifier expects 0.4", copy.deepcopy(bundle),
        expected_threshold=0.4)
    b = copy.deepcopy(bundle); b["attestation"]["signature"] = b["attestation"]["signature"].upper()
    neg("signature_uppercase", "same signature bytes, non-canonical spelling", b)
    b = copy.deepcopy(bundle); b["alg"] = "none"
    neg("extra_top_level_field", "unsigned field riding along", b)
    b = copy.deepcopy(bundle); b["attestation"]["body"]["v"] = 2
    b["attestation"]["signature"] = sign(S.TAG_ATTESTATION, b["attestation"]["body"])
    neg("future_version_signed", "correctly signed, unknown version", b)
    b = copy.deepcopy(bundle); b["commitment"]["body"]["created_at"] = CREATED_MS / 1000
    neg("float_timestamp_signed", "correctly signed, created_at is a float", resign(b))
    b = copy.deepcopy(bundle); b["commitment"]["body"]["commitment"] = format(S.commit(r, (s + 1) % S.Q), "x")
    neg("commitment_swapped_signed", "a different commitment, signed and re-linked: proof must fail", resign(b))
    b = copy.deepcopy(bundle); bp = b["attestation"]["body"]["proof"]["bit_proofs"]
    bp[0]["z0"], bp[0]["z1"] = bp[0]["z1"], bp[0]["z0"]
    b["attestation"]["signature"] = sign(S.TAG_ATTESTATION, b["attestation"]["body"])
    neg("bit_proof_tampered_signed", "proof altered, then signed: the maths must catch it", b)
    neg("off_grid_threshold", "expected threshold not a multiple of 1/100000", copy.deepcopy(bundle),
        expected_threshold=0.500001)

    # --- signed (non-ZK) claims: valid ones and shape violations, all signed
    def signed_bundle(claim, payload, att_id):
        body = {"v": 1, "key_id": key_id, "attestation_id": att_id, "entry_id": payload["entry_id"],
                "claim_type": claim, "is_zero_knowledge": False, "scheme": S.SCHEME_SIGNED,
                "public_inputs": payload, "proof": None, "commitment_record_hash": None,
                "created_at": CREATED_MS + 500}
        return {"format": S.BUNDLE_FORMAT,
                "attestation": {"body": body, "signature": sign(S.TAG_ATTESTATION, body)}}

    policy = {"entry_id": ENTRY, "claim": "redaction_applied", "rules_fired": ["pii:email", "pii:phone"]}
    review = {"entry_id": ENTRY, "resolved_by": "reviewer@example.test", "approved": False,
              "final_decision": "BLOCK", "resolution_entry_id": "vector-resolution-0001",
              "notes": "caf\u00e9 \u2014 not approved"}
    valid_signed = []
    for claim, pl, aid in (("policy_redaction", policy, "vector-attestation-0002"),
                           ("review_approval", review, "vector-attestation-0003")):
        b = signed_bundle(claim, pl, aid)
        inputs = {"expected_entry_id": ENTRY, "expected_claim_type": claim, "expected_threshold": None}
        out = S.verify_bundle(b, verify, **inputs)
        assert out["valid"], out
        valid_signed.append({"verify_inputs": inputs, "bundle": b, "expected": out})
    for name, why, claim, pl in (
            ("policy_unsorted_signed", "signed, rules_fired not sorted", "policy_redaction",
             {**policy, "rules_fired": ["pii:phone", "pii:email"]}),
            ("review_decision_contradicts_signed", "signed, approved=false but final_decision ALLOW",
             "review_approval", {**review, "final_decision": "ALLOW"})):
        b = signed_bundle(claim, pl, "vector-attestation-bad")
        inputs = {"expected_entry_id": ENTRY, "expected_claim_type": claim, "expected_threshold": None}
        out = S.verify_bundle(b, verify, **inputs)
        assert not out["valid"]
        negatives.append({"name": name, "why": why, "verify_inputs": inputs, "bundle": b,
                          "expected_valid": False, "reference_reason": out["reason"]})

    vectors = {
        "spec": "govkit Protocol Specification v3 (draft)",
        "warning": "TEST ONLY. The private key is published and the proof randomness is seeded.",
        "group": {
            "P": format(S.P, "x"), "Q": format(S.Q, "x"),
            "G": format(S.G, "x"), "H": format(S.H, "x"),
            "G_seed": "govkit/zk/generator/G/v2", "H_seed": "govkit/zk/generator/H/v2",
            "GROUP_ID": S.GROUP_ID,
        },
        "transcript": {
            "domain": "govkit/test-vector/transcript",
            "absorb": [["int", "zero", "0"], ["int", "big", "G"], ["bytes", "bytes", "616263"]],
            "challenge_label": "c",
            "challenge": format(transcript_challenge, "x"),
        },
        "quantisation": [
            {"risk": x, "r": S.quantize_risk(x)} for x in (0.0, 0.1, 0.29, 0.31, 0.499996, 0.5, 1.0)
        ],
        "thresholds": {"accepted": {str(x): S.scale_threshold(x) for x in (0.0, 0.29, 0.5, 0.7)},
                       "refused": [0.123456, 1.0, -0.5]},
        "rng": {"seed_hex": SEED.hex(),
                "construction": "block_i = SHA-256(b'govkit/test-vector-rng/v1' || seed || i as 8 bytes BE); "
                                "randbelow(n) takes ceil(bitlen(n)/8)+16 bytes, big-endian, mod n",
                "draw_order": "s_r first, then prove_risk_at_most: r_0..r_16, then per bit i: k, e_sim, z_sim"},
        "commitment": {"value_r": r, "blinding_s": format(s, "x"), "C": format(C, "x")},
        "proof_sha256": S.sha256_hex(S.canonical_json(proof.to_dict())),
        "test_key": {"key_id": key_id, "public_pem": pub_pem.decode(), "public_der_hex": pub_der.hex(),
                     "private_pem_TEST_ONLY": priv_pem.decode(),
                     "signature": "RSA-PSS, SHA-256, MGF1-SHA-256, salt length = maximum"},
        "valid": {"verify_inputs": expect, "bundle": bundle, "expected": ok},
        "valid_signed": valid_signed,
        "invalid": negatives,
    }
    out = Path(a.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(vectors, indent=1, sort_keys=True) + "\n")
    print(f"wrote {out} ({out.stat().st_size // 1024} KB): 1 valid, {len(negatives)} invalid")


if __name__ == "__main__":
    main()
