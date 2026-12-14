"""Second govkit v3 bundle verifier, written from the specification.

It shares no code with govkit: its own canonical JSON encoder, hex parsing,
group-membership test (Euler's criterion, not the Jacobi symbol), plain pow()
instead of fixed-base tables, its own transcript, generator derivation and
step order. Its purpose is differential testing: where the two verifiers
disagree, the spec or one implementation is wrong.

Limits on independence: the same author wrote the spec, the reference code
and this file. A verifier from someone who has only read the spec is still
the stronger check.

Standard library only (plus the caller's signature function).
"""
from __future__ import annotations

import hashlib
import math
import re
from typing import Any, Callable, Dict, Mapping, Optional, Union

# ---------------------------------------------------------------- constants (spec: Group)
P = int(
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404"
    "DDEF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406"
    "B7EDEE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF0598DA48361C55D39A69163FA8FD"
    "24CF5F83655D23DCA3AD961C62F356208552BB9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E46"
    "2E36CE3BE39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF6955817183995497CEA956AE515D226"
    "1898FA051015728E5A8AACAA68FFFFFFFFFFFFFFFF", 16)
Q = (P - 1) >> 1
CHALLENGE_SPACE = 2 ** 256
NBITS = 18
SCALE = 100000

RANGE_SCHEME = "govkit.zk.range/cds94-bitdecomp/modp2048-sha256/v3"
SIGNED_SCHEME = "govkit.attest.signed/v2"
BUNDLE_FMT = "govkit.zk.bundle/v1"
COMMIT_TAG = b"govkit.commitment.v2"
ATTEST_TAG = b"govkit.attest.v2"
CLAIM_TEXT = "risk_signal <= threshold"
CONTEXT_CLAIM = "risk_scaled <= threshold_scaled"
SCHEME_FOR_CLAIM = {"risk_threshold": RANGE_SCHEME, "policy_redaction": SIGNED_SCHEME,
                    "review_approval": SIGNED_SCHEME}


def derive_generator(seed: bytes) -> int:
    for ctr in range(65536):
        m = b"".join(hashlib.sha512(seed + bytes([ctr >> 8, ctr & 0xFF, j])).digest() for j in range(5))
        c = pow(int.from_bytes(m, "big") % P, 2, P)
        if c not in (0, 1):
            return c
    raise RuntimeError("no generator")


G = derive_generator(b"govkit/zk/generator/G/v2")
H = derive_generator(b"govkit/zk/generator/H/v2")
GROUP_ID = hashlib.sha256(("modp2048|%x|%x|%x" % (P, G, H)).encode("ascii")).hexdigest()


def in_group(x: Any) -> bool:
    """Euler's criterion: x is a nonzero QR mod P iff x^Q == 1."""
    return type(x) is int and 0 < x < P and pow(x, Q, P) == 1


# ---------------------------------------------------------------- encodings (spec: Encodings)
_ESC = {'"': '\\"', "\\": "\\\\", "\n": "\\n", "\r": "\\r", "\t": "\\t", "\b": "\\b", "\f": "\\f"}


def _enc_str(s: str) -> str:
    out = ['"']
    for ch in s:
        o = ord(ch)
        if ch in _ESC:
            out.append(_ESC[ch])
        elif o < 0x20 or 0x7F <= o <= 0xFFFF:  # DEL (0x7F) is escaped too
            out.append("\\u%04x" % o)
        elif o > 0xFFFF:
            o -= 0x10000
            out.append("\\u%04x\\u%04x" % (0xD800 + (o >> 10), 0xDC00 + (o & 0x3FF)))
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def cjson(x: Any) -> str:
    if x is None:
        return "null"
    if x is True:
        return "true"
    if x is False:
        return "false"
    if type(x) is int:
        return str(x)
    if type(x) is float:
        if not math.isfinite(x):
            raise ValueError("non-finite float")
        return repr(x)
    if type(x) is str:
        return _enc_str(x)
    if type(x) is list:
        return "[" + ",".join(cjson(v) for v in x) + "]"
    if type(x) is dict:
        if not all(type(k) is str for k in x):
            raise ValueError("non-string key")
        keys = sorted(x, key=lambda k: [ord(c) for c in k])
        return "{" + ",".join(_enc_str(k) + ":" + cjson(x[k]) for k in keys) + "}"
    raise ValueError("unsupported JSON type")


def cbytes(x: Any) -> bytes:
    return cjson(x).encode("ascii")


_BIGHEX = re.compile(r"(?:0|[1-9a-f][0-9a-f]*)\Z")
_SIGHEX = re.compile(r"(?:[0-9a-f][0-9a-f])+\Z")
_H64 = re.compile(r"[0-9a-f]{64}\Z")


def big(x: Any) -> int:
    if type(x) is not str or len(x) > 520 or not _BIGHEX.match(x):
        raise ValueError("bad big-integer hex")
    return int(x, 16)


def is_int(x: Any) -> bool:
    return type(x) is int


def is_ms(x: Any) -> bool:
    return type(x) is int and 0 <= x < 2 ** 53


def threshold_to_T(t: Any) -> int:
    if type(t) not in (int, float):
        raise ValueError("threshold type")
    if type(t) is float and not math.isfinite(t):
        raise ValueError("threshold not finite")
    if not (0 <= t < 1):
        raise ValueError("threshold range")
    T = round(t * SCALE)
    if T / SCALE != t:
        raise ValueError("threshold off grid")
    return T


# ---------------------------------------------------------------- transcript (spec: Range proof)
class T_:
    def __init__(self, domain: str):
        self.h = hashlib.sha256()
        self.put(b"domain", domain.encode())

    def put(self, label: bytes, data: bytes) -> None:
        self.h.update(len(label).to_bytes(4, "big"))
        self.h.update(label)
        self.h.update(len(data).to_bytes(8, "big"))
        self.h.update(data)

    def put_int(self, label: str, n: int) -> None:
        self.put(label.encode(), n.to_bytes(max(1, (n.bit_length() + 7) // 8), "big"))

    def copy(self) -> "T_":
        t = T_.__new__(T_)
        t.h = self.h.copy()
        return t

    def challenge(self, label: str) -> int:
        t = self.copy()
        t.put(b"challenge", label.encode())
        return int.from_bytes(t.h.digest(), "big")


def check_range_proof(C_r: int, T: int, proof: Any, context: bytes) -> bool:
    if not in_group(C_r) or not (0 <= T < SCALE):
        return False
    if type(proof) is not dict or set(proof) != {"k_bits", "bit_commitments", "bit_proofs"}:
        return False
    if not is_int(proof["k_bits"]) or proof["k_bits"] != NBITS:
        return False
    bcs, bps = proof["bit_commitments"], proof["bit_proofs"]
    if type(bcs) is not list or type(bps) is not list or len(bcs) != NBITS or len(bps) != NBITS:
        return False
    Cs = [big(c) for c in bcs]
    C_d = pow(G, T, P) * pow(C_r, P - 2, P) % P

    base = T_(RANGE_SCHEME)
    base.put(b"group", GROUP_ID.encode("ascii"))
    base.put(b"context", context)
    base.put_int("k_bits", NBITS)
    base.put_int("C_target", C_d)
    for i, c in enumerate(Cs):
        base.put_int("C_bit_%d" % i, c)

    g_inv = pow(G, P - 2, P)
    for i in range(NBITS):
        bp = bps[i]
        if type(bp) is not dict or set(bp) != {"a0", "a1", "e0", "e1", "z0", "z1"}:
            return False
        a0, a1, e0, e1, z0, z1 = (big(bp[k]) for k in ("a0", "a1", "e0", "e1", "z0", "z1"))
        C = Cs[i]
        if not (in_group(C) and in_group(a0) and in_group(a1)):
            return False
        if not (e0 < CHALLENGE_SPACE and e1 < CHALLENGE_SPACE and z0 < Q and z1 < Q):
            return False
        t = base.copy()
        t.put_int("bit_index", i)
        t.put_int("C", C)
        t.put_int("a0", a0)
        t.put_int("a1", a1)
        if (e0 + e1) % CHALLENGE_SPACE != t.challenge("bit"):
            return False
        if pow(H, z0, P) != a0 * pow(C, e0, P) % P:
            return False
        if pow(H, z1, P) != a1 * pow(C * g_inv % P, e1, P) % P:
            return False
    acc = 1
    for i, c in enumerate(Cs):
        acc = acc * pow(c, 1 << i, P) % P
    return acc == C_d


# ---------------------------------------------------------------- verification (spec: Verification algorithm)
SigFn = Callable[[bytes, bytes], Any]
Checker = Union[SigFn, Mapping[str, SigFn]]

ATT_FIELDS = {"v", "key_id", "attestation_id", "entry_id", "claim_type", "is_zero_knowledge", "scheme",
              "public_inputs", "proof", "commitment_record_hash", "created_at"}
COM_FIELDS = {"v", "key_id", "scheme", "entry_id", "commitment", "scale", "k_bits", "audit_ref",
              "prev_record_hash", "created_at"}


def _payload_ok(claim: str, pl: dict) -> bool:
    """Spec: Records, signed payloads."""
    if type(pl.get("entry_id")) is not str or pl["entry_id"] == "":
        return False
    text = lambda v, empty_ok: type(v) is str and len(v) <= 4096 and (empty_ok or len(v) > 0)  # noqa: E731
    if claim == "policy_redaction":
        if set(pl) != {"entry_id", "claim", "rules_fired"} or type(pl["rules_fired"]) is not list:
            return False
        rules = pl["rules_fired"]
        for i, r in enumerate(rules):
            if not (text(r, False) and r[:4] == "pii:"):
                return False
            if i and not rules[i - 1] < r:
                return False
        return pl["claim"] == ("no_pii_matched" if len(rules) == 0 else "redaction_applied")
    if claim == "review_approval":
        if set(pl) != {"entry_id", "resolved_by", "approved", "final_decision", "resolution_entry_id", "notes"}:
            return False
        if pl["approved"] is not True and pl["approved"] is not False:
            return False
        want = "ALLOW" if pl["approved"] else "BLOCK"
        rid = pl["resolution_entry_id"]
        return (text(pl["resolved_by"], False) and pl["final_decision"] == want
                and (rid is None or text(rid, False)) and text(pl["notes"], True))
    return False


def _bad(reason: str) -> Dict[str, Any]:
    return {"valid": False, "reason": reason}


def _sig_ok(checker: Checker, tag: bytes, body: dict, sig: Any) -> bool:
    if type(sig) is not str or len(sig) > 2048 or not _SIGHEX.match(sig):
        return False
    kid = body.get("key_id")
    if type(kid) is not str or kid == "":
        return False
    fn = checker.get(kid) if isinstance(checker, Mapping) else checker
    if fn is None:
        return False
    try:
        return fn(tag + b"\x00" + cbytes(body), bytes.fromhex(sig)) is True
    except Exception:
        return False


def _env(x: Any) -> Optional[dict]:
    if type(x) is dict and set(x) == {"body", "signature"} and type(x["body"]) is dict:
        return x
    return None


def verify(bundle: Any, checker: Checker, expected_entry_id: Any, expected_claim_type: Any,
           expected_threshold: Any = None) -> Dict[str, Any]:
    try:
        return _verify(bundle, checker, expected_entry_id, expected_claim_type, expected_threshold)
    except Exception as e:
        return _bad("malformed bundle: %s" % type(e).__name__)


def _verify(bundle, checker, want_entry, want_claim, want_t):
    # 1
    if type(want_entry) is not str or not want_entry:
        return _bad("expected_entry_id is required")
    if want_claim not in SCHEME_FOR_CLAIM:
        return _bad("expected_claim_type is required and must be a known claim type")
    # 2
    if type(bundle) is not dict or bundle.get("format") != BUNDLE_FMT:
        return _bad("unknown bundle format")
    keys = set(bundle)
    if keys not in ({"format", "attestation", "commitment"}, {"format", "attestation"}):
        return _bad("bundle has unexpected or missing fields")
    # 3
    att = _env(bundle.get("attestation"))
    if att is None:
        return _bad("attestation body missing")
    a = att["body"]
    if set(a) != ATT_FIELDS:
        return _bad("attestation has unexpected or missing fields")
    # 4
    if not _sig_ok(checker, ATTEST_TAG, a, att["signature"]):
        return _bad("attestation signature invalid")
    if not (is_int(a["v"]) and a["v"] == 1):
        return _bad("unsupported attestation version")
    # 5
    if a["entry_id"] != want_entry:
        return _bad("attestation is for a different entry")
    if a["claim_type"] != want_claim:
        return _bad("attestation is for a different claim type")
    scheme = a["scheme"]
    if scheme != SCHEME_FOR_CLAIM[a["claim_type"]]:
        return _bad("scheme does not match claim type")
    # 6
    is_range = scheme == RANGE_SCHEME
    if keys != ({"format", "attestation", "commitment"} if is_range else {"format", "attestation"}):
        return _bad("bundle has unexpected or missing fields")
    if a["is_zero_knowledge"] is not is_range:
        return _bad("is_zero_knowledge does not match the scheme")
    if type(a["attestation_id"]) is not str or not is_ms(a["created_at"]):
        return _bad("malformed attestation fields")
    # 7
    if not is_range:
        pl = a["public_inputs"]
        if type(pl) is not dict or pl.get("entry_id") != a["entry_id"]:
            return _bad("signed payload does not match entry")
        if a["proof"] is not None or a["commitment_record_hash"] is not None:
            return _bad("signed attestation carries proof fields")
        if not _payload_ok(a["claim_type"], pl):
            return _bad("signed payload has the wrong shape")
        return {"valid": True, "claim_type": a["claim_type"], "is_zero_knowledge": False,
                "entry_id": a["entry_id"], "key_id": a["key_id"], "payload": pl}
    # 8
    if want_t is None:
        return _bad("expected_threshold is required for risk_threshold claims")
    T = threshold_to_T(want_t)
    # 9
    com = _env(bundle.get("commitment"))
    if com is None:
        return _bad("commitment record missing")
    c = com["body"]
    if set(c) != COM_FIELDS:
        return _bad("commitment has unexpected or missing fields")
    if not _sig_ok(checker, COMMIT_TAG, c, com["signature"]):
        return _bad("commitment signature invalid")
    if not (is_int(c["v"]) and c["v"] == 1):
        return _bad("unsupported commitment version")
    if c["scheme"] != RANGE_SCHEME:
        return _bad("commitment scheme does not match")
    if c["entry_id"] != a["entry_id"]:
        return _bad("commitment belongs to a different entry")
    if not (is_ms(c["created_at"]) and (c["audit_ref"] is None or type(c["audit_ref"]) is str)
            and type(c["prev_record_hash"]) is str and _H64.match(c["prev_record_hash"])):
        return _bad("malformed commitment fields")
    # 10
    crh = hashlib.sha256(cbytes(c)).hexdigest()
    if a["commitment_record_hash"] != crh:
        return _bad("attestation does not reference this commitment")
    if not (is_int(c["scale"]) and c["scale"] == SCALE):
        return _bad("unsupported scale")
    if not (is_int(c["k_bits"]) and c["k_bits"] == NBITS):
        return _bad("unsupported k_bits")
    # 11
    pi = a["public_inputs"]
    if type(pi) is not dict or set(pi) != {"claim", "threshold_scaled", "scale"}:
        return _bad("malformed public inputs")
    if pi["claim"] != CLAIM_TEXT:
        return _bad("public inputs state a different claim")
    if not (is_int(pi["threshold_scaled"]) and is_int(pi["scale"]) and pi["scale"] == c["scale"]):
        return _bad("malformed public inputs")
    if pi["threshold_scaled"] != T:
        return _bad("proof is for a different threshold")
    # 12
    try:
        C_r = big(c["commitment"])
        ctx = cbytes({"claim": CONTEXT_CLAIM, "entry_id": a["entry_id"], "commitment_record_hash": crh,
                      "threshold_scaled": T, "scale": SCALE})
        ok = check_range_proof(C_r, T, a["proof"], ctx)
    except Exception:
        ok = False
    if not ok:
        return _bad("range proof does not verify")
    # 13
    return {"valid": True, "claim_type": "risk_threshold", "is_zero_knowledge": True,
            "entry_id": a["entry_id"], "claim": CLAIM_TEXT, "key_id": a["key_id"],
            "threshold": T / SCALE, "threshold_scaled": T, "scale": SCALE,
            "committed_at": c["created_at"]}
