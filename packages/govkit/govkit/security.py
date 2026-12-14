"""
govkit.security — zero-knowledge range proofs and standalone verification.

What this module proves
-----------------------
For a Pedersen commitment C_r = g^r * h^s to an entry's risk score r (scaled
to an integer), it proves "r <= T" for a public threshold T without revealing
r. The proof is a bit-decomposition range proof on d = T - r, with
one Chaum-Damgard-Schoenmakers OR-proof per bit, made non-interactive with
a domain-separated Fiat-Shamir transcript.

What the proof is bound to
--------------------------
Every challenge hashes: the scheme id, the group parameters, a caller-
supplied context (entry id, commitment record hash, threshold, scale), the
target commitment, every bit commitment, and the bit index. A proof made
for one entry, threshold or commitment does not verify against any other.

Trust model (read this before making claims about it)
------------------------------------------------------
* The commitment C_r is signed by the engine key when the governance
  decision is made (see ledger.py). The proof shows the *signed* value is
  at or below the threshold. It does not show the engine computed r honestly;
  that rests on the engine key and the audit chain/anchoring.
* The proof has no lower bound: a commitment to a "negative" value
  (e.g. Q - 5) would also prove "at or below the threshold". Only the engine
  stops that, by refusing to commit to anything outside 0 <= r <= scale.
  A verifier is trusting the engine key for that bound.
* The claim is "risk <= T", matching the engine's rule (REVIEW only when
  risk > risk_review_threshold), so every entry ALLOWed on risk can be
  proven. Thresholds are restricted to [0, 1): "risk <= 1" or above would
  be true of every entry. Verifiers must say which threshold they expect.
* "Zero-knowledge" here means: someone holding only an exported bundle
  learns nothing about r beyond "r <= T". It does not hide r from the
  operator, who holds the audit log.
* Hand-written, not externally audited. Group: RFC 3526 group 14
  (2048-bit MODP, ~112-bit security). Bundles are ~50 KB as JSON. A move to an
  audited elliptic-curve Bulletproofs library would cut size and time;
  the "scheme" field exists so that can happen without breaking old
  bundles.

verify_bundle() needs no engine and no database: only the bundle and a
signature-verification callable for the engine's public key.
"""

from __future__ import annotations

import hashlib
import json
import math
import re
import secrets
import threading
from dataclasses import dataclass
from fractions import Fraction
from typing import Any, Callable, Dict, List, Mapping, Optional, Union

# v3: claim changed from "<" to "<=" (matches the engine rule). v2 bundles are refused.
SCHEME_RANGE = "govkit.zk.range/cds94-bitdecomp/modp2048-sha256/v3"
SCHEME_SIGNED = "govkit.attest.signed/v2"
BUNDLE_FORMAT = "govkit.zk.bundle/v1"

# ============================================================================
# Group: RFC 3526 group 14, quadratic-residue subgroup of prime order Q
# ============================================================================

_P_HEX = (
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD"
    "129024E088A67CC74020BBEA63B139B22514A08798E3404"
    "DDEF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C"
    "245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406"
    "B7EDEE386BFB5A899FA5AE9F24117C4B1FE649286651ECE"
    "45B3DC2007CB8A163BF0598DA48361C55D39A69163FA8FD"
    "24CF5F83655D23DCA3AD961C62F356208552BB9ED529077"
    "096966D670C354E4ABC9804F1746C08CA18217C32905E46"
    "2E36CE3BE39E772C180E86039B2783A2EC07A28FB5C55DF"
    "06F4C52C9DE2BCBF6955817183995497CEA956AE515D226"
    "1898FA051015728E5A8AACAA68FFFFFFFFFFFFFFFF"
)
P = int(_P_HEX, 16)
Q = (P - 1) // 2  # P is a safe prime, so the QR subgroup has prime order Q

CHALLENGE_BITS = 256
CHALLENGE_MOD = 1 << CHALLENGE_BITS  # < Q, so challenge differences are invertible mod Q

K_BITS = 18          # proves d in [0, 2^18); covers RISK_SCALE with headroom
RISK_SCALE = 100_000  # risk in [0, 1] -> integer with 5 decimal places


def _hash_to_subgroup(seed: bytes) -> int:
    """Nothing-up-my-sleeve generator: hash to an integer mod P, then square
    into the QR subgroup. Nobody knows its discrete log relative to any
    other generator derived this way."""
    for ctr in range(1 << 16):
        material = b"".join(
            hashlib.sha512(seed + ctr.to_bytes(2, "big") + bytes([j])).digest()
            for j in range(5)
        )  # 2560 bits, reduced mod P: close to uniform
        x = int.from_bytes(material, "big") % P
        cand = pow(x, 2, P)
        if cand not in (0, 1):
            return cand
    raise RuntimeError("failed to derive a group element")


G = _hash_to_subgroup(b"govkit/zk/generator/G/v2")
H = _hash_to_subgroup(b"govkit/zk/generator/H/v2")
assert G != H and G not in (0, 1) and H not in (0, 1)
G_INV = pow(G, -1, P)

GROUP_ID = hashlib.sha256(
    f"modp2048|{P:x}|{G:x}|{H:x}".encode()
).hexdigest()


def jacobi(a: int, n: int) -> int:
    """Jacobi symbol (a/n) for odd n > 0. For prime P this is the Legendre
    symbol: 1 exactly when a is a nonzero quadratic residue, i.e. a member
    of the order-Q subgroup. Far cheaper than pow(a, Q, P)."""
    a %= n
    result = 1
    while a:
        tz = (a & -a).bit_length() - 1
        a >>= tz
        if tz & 1 and n % 8 in (3, 5):
            result = -result
        a, n = n, a
        if a % 4 == 3 and n % 4 == 3:
            result = -result
        a %= n
    return result if n == 1 else 0


def is_group_element(x: Any) -> bool:
    """True iff x is an int in [1, P-1] inside the prime-order subgroup."""
    return (
        isinstance(x, int)
        and not isinstance(x, bool)
        and 0 < x < P
        and jacobi(x, P) == 1
    )


def _is_scalar(x: Any, bound: int) -> bool:
    return isinstance(x, int) and not isinstance(x, bool) and 0 <= x < bound


# ----------------------------------------------------------------------------
# Fixed-base exponentiation for G and H (about 5x faster than pow here)
# ----------------------------------------------------------------------------

_WINDOW = 6
_MASK = (1 << _WINDOW) - 1
_tables: Dict[int, List[List[int]]] = {}
_tables_lock = threading.Lock()


def _build_table(base: int) -> List[List[int]]:
    n_windows = (Q.bit_length() + _WINDOW - 1) // _WINDOW
    table = []
    b = base
    for _ in range(n_windows):
        row = [1] * (1 << _WINDOW)
        acc = 1
        for j in range(1, 1 << _WINDOW):
            acc = acc * b % P
            row[j] = acc
        table.append(row)
        b = pow(b, 1 << _WINDOW, P)
    return table


def _table_for(base: int) -> List[List[int]]:
    t = _tables.get(base)
    if t is None:
        with _tables_lock:
            t = _tables.get(base)
            if t is None:
                t = _build_table(base)
                _tables[base] = t
    return t


def warm_up() -> None:
    """Build the G/H tables now (~0.7 s) instead of on the first proof.
    Call once at startup, and once per worker process if you use one."""
    _table_for(G)
    _table_for(H)


def fixed_pow(base: int, e: int) -> int:
    table = _table_for(base)
    e %= Q
    r = 1
    w = 0
    while e:
        d = e & _MASK
        if d:
            r = r * table[w][d] % P
        e >>= _WINDOW
        w += 1
    return r


def rand_scalar() -> int:
    return secrets.randbelow(Q)


class TestVectorRng:
    """Deterministic randbelow for TEST VECTORS ONLY. Never use for real
    proofs: anyone who knows the seed learns the blindings and hence r.

    Block i = SHA-256(b"govkit/test-vector-rng/v1" || seed || i as 8 bytes
    big-endian). randbelow(n) takes ceil(bitlen(n)/8)+16 bytes from the
    stream (concatenated blocks), reads them big-endian, and reduces mod n
    (the extra 128 bits keep the bias negligible)."""

    def __init__(self, seed: bytes):
        self._seed = seed
        self._ctr = 0
        self._buf = b""

    def _take(self, n: int) -> bytes:
        while len(self._buf) < n:
            self._buf += hashlib.sha256(b"govkit/test-vector-rng/v1" + self._seed
                                        + self._ctr.to_bytes(8, "big")).digest()
            self._ctr += 1
        out, self._buf = self._buf[:n], self._buf[n:]
        return out

    def __call__(self, n: int) -> int:
        k = (n.bit_length() + 7) // 8 + 16
        return int.from_bytes(self._take(k), "big") % n


def commit(value: int, blinding: int) -> int:
    """Pedersen commitment g^value * h^blinding mod P."""
    return fixed_pow(G, value) * fixed_pow(H, blinding) % P


# ============================================================================
# Canonical encoding and the Fiat-Shamir transcript
# ============================================================================

def canonical_json(obj: Any) -> bytes:
    """The single byte encoding everything is hashed or signed over."""
    return json.dumps(
        obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False
    ).encode()


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class Transcript:
    """Length-prefixed, labelled SHA-256 transcript. Every field is framed,
    so no two different transcripts encode to the same bytes."""

    def __init__(self, domain: str):
        self._h = hashlib.sha256()
        self._absorb(b"domain", domain.encode())

    def _absorb(self, label: bytes, data: bytes) -> None:
        self._h.update(len(label).to_bytes(4, "big") + label)
        self._h.update(len(data).to_bytes(8, "big") + data)

    def append_bytes(self, label: str, data: bytes) -> None:
        self._absorb(label.encode(), data)

    def append_int(self, label: str, x: int) -> None:
        self._absorb(label.encode(), x.to_bytes((x.bit_length() + 7) // 8 or 1, "big"))

    def fork(self) -> "Transcript":
        t = Transcript.__new__(Transcript)
        t._h = self._h.copy()
        return t

    def challenge(self, label: str) -> int:
        t = self.fork()
        t._absorb(b"challenge", label.encode())
        return int.from_bytes(t._h.digest(), "big")  # 256 bits == CHALLENGE_BITS


# ============================================================================
# Bit proof: CDS94 OR-proof that C opens to 0 or 1
# ============================================================================

@dataclass(frozen=True)
class BitProof:
    a0: int
    a1: int
    e0: int
    e1: int
    z0: int
    z1: int


def _bit_challenge(base: Transcript, index: int, C: int, a0: int, a1: int) -> int:
    t = base.fork()
    t.append_int("bit_index", index)
    t.append_int("C", C)
    t.append_int("a0", a0)
    t.append_int("a1", a1)
    return t.challenge("bit")


RandBelow = Callable[[int], int]


def prove_bit(base: Transcript, index: int, C: int, bit: int, blinding: int,
              rng: Optional[RandBelow] = None) -> BitProof:
    if bit not in (0, 1):
        raise ValueError("bit must be 0 or 1")
    rb = rng or secrets.randbelow
    target = (C, C * G_INV % P)  # statements: C = h^s  or  C/g = h^s

    k = rb(Q)
    e_sim = rb(CHALLENGE_MOD)
    z_sim = rb(Q)
    other = 1 - bit
    a_real = fixed_pow(H, k)
    a_sim = fixed_pow(H, z_sim) * pow(pow(target[other], e_sim, P), -1, P) % P

    a = [0, 0]
    a[bit], a[other] = a_real, a_sim
    e = _bit_challenge(base, index, C, a[0], a[1])
    e_real = (e - e_sim) % CHALLENGE_MOD
    z_real = (k + e_real * blinding) % Q

    es, zs = [0, 0], [0, 0]
    es[bit], es[other] = e_real, e_sim
    zs[bit], zs[other] = z_real, z_sim
    return BitProof(a0=a[0], a1=a[1], e0=es[0], e1=es[1], z0=zs[0], z1=zs[1])


def verify_bit(base: Transcript, index: int, C: int, p: BitProof) -> bool:
    if not (is_group_element(C) and is_group_element(p.a0) and is_group_element(p.a1)):
        return False
    if not all(_is_scalar(x, CHALLENGE_MOD) for x in (p.e0, p.e1)):
        return False
    if not all(_is_scalar(x, Q) for x in (p.z0, p.z1)):
        return False
    e = _bit_challenge(base, index, C, p.a0, p.a1)
    if (p.e0 + p.e1) % CHALLENGE_MOD != e:
        return False
    t1 = C * G_INV % P
    if fixed_pow(H, p.z0) != p.a0 * pow(C, p.e0, P) % P:
        return False
    return fixed_pow(H, p.z1) == p.a1 * pow(t1, p.e1, P) % P


# ============================================================================
# Range proof, bound to a target commitment and a context
# ============================================================================

@dataclass(frozen=True)
class RangeProof:
    bit_commitments: List[int]
    bit_proofs: List[BitProof]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "k_bits": len(self.bit_commitments),
            "bit_commitments": [format(c, "x") for c in self.bit_commitments],
            "bit_proofs": [
                {k: format(getattr(p, k), "x") for k in ("a0", "a1", "e0", "e1", "z0", "z1")}
                for p in self.bit_proofs
            ],
        }

    @classmethod
    def from_dict(cls, d: Dict[str, Any]) -> "RangeProof":
        """Strict parse: wrong shapes or non-hex strings raise ValueError."""
        if not isinstance(d, dict) or set(d) != _PROOF_KEYS:
            raise ValueError("range proof must have exactly the keys " + ", ".join(sorted(_PROOF_KEYS)))
        if not is_strict_int(d["k_bits"]) or d["k_bits"] != K_BITS:
            raise ValueError("unsupported k_bits in proof")
        bc, bp = d["bit_commitments"], d["bit_proofs"]
        if not isinstance(bc, list) or not isinstance(bp, list):
            raise ValueError("range proof lists missing")
        # Length first: a million-entry list is refused before any parsing.
        if len(bc) != K_BITS or len(bp) != K_BITS:
            raise ValueError("range proof has the wrong number of bits")

        h = parse_hex

        proofs = []
        for p in bp:
            if not isinstance(p, dict) or set(p) != _BIT_PROOF_KEYS:
                raise ValueError("bad bit proof")
            proofs.append(BitProof(**{k: h(p[k]) for k in ("a0", "a1", "e0", "e1", "z0", "z1")}))
        return cls(bit_commitments=[h(c) for c in bc], bit_proofs=proofs)


_PROOF_KEYS = frozenset({"k_bits", "bit_commitments", "bit_proofs"})
_BIT_PROOF_KEYS = frozenset({"a0", "a1", "e0", "e1", "z0", "z1"})


def _range_transcript(context: bytes, C_target: int, bit_commitments: List[int]) -> Transcript:
    t = Transcript(SCHEME_RANGE)
    t.append_bytes("group", GROUP_ID.encode())
    t.append_bytes("context", context)
    t.append_int("k_bits", K_BITS)
    t.append_int("C_target", C_target)
    for i, c in enumerate(bit_commitments):
        t.append_int(f"C_bit_{i}", c)
    return t


def prove_range(value: int, blinding: int, C_target: int, context: bytes,
                rng: Optional[RandBelow] = None) -> RangeProof:
    """Prove C_target = commit(value, blinding) with 0 <= value < 2^K_BITS."""
    if not (0 <= value < (1 << K_BITS)):
        raise ValueError("value outside the provable range; refusing to build a false proof")
    if commit(value, blinding) != C_target:
        raise ValueError("opening does not match C_target")

    bits = [(value >> i) & 1 for i in range(K_BITS)]
    rb = rng or secrets.randbelow  # rng: test vectors only, never in production
    r = [rb(Q) for _ in range(K_BITS - 1)]
    partial = sum(ri << i for i, ri in enumerate(r)) % Q
    r.append((blinding - partial) * pow(1 << (K_BITS - 1), -1, Q) % Q)

    Cs = [(G if bits[i] else 1) * fixed_pow(H, r[i]) % P for i in range(K_BITS)]
    base = _range_transcript(context, C_target, Cs)
    proofs = [prove_bit(base, i, Cs[i], bits[i], r[i], rng) for i in range(K_BITS)]
    return RangeProof(bit_commitments=Cs, bit_proofs=proofs)


def verify_range(C_target: int, proof: RangeProof, context: bytes) -> bool:
    if not is_group_element(C_target):
        return False
    if len(proof.bit_commitments) != K_BITS or len(proof.bit_proofs) != K_BITS:
        return False
    base = _range_transcript(context, C_target, proof.bit_commitments)
    for i, (C, bp) in enumerate(zip(proof.bit_commitments, proof.bit_proofs)):
        if not verify_bit(base, i, C, bp):
            return False
    acc = 1  # Horner: prod C_i^(2^i)
    for C in reversed(proof.bit_commitments):
        acc = acc * acc % P * C % P
    return acc == C_target


# ============================================================================
# Risk-threshold claim on top of the range proof
# ============================================================================

def scale_threshold(threshold: float, scale: int = RISK_SCALE) -> int:
    """Thresholds must lie in [0, 1): a risk score is in [0, 1], so "risk <= 1"
    (or anything larger) would be true of every entry and prove nothing."""
    if not isinstance(threshold, (int, float)) or isinstance(threshold, bool):
        raise ValueError("threshold must be a number")
    if isinstance(threshold, float) and not math.isfinite(threshold):
        raise ValueError("threshold must be finite")
    if not (0 <= threshold < 1):  # checked before multiplying: no overflow on 1e308 or 10**400
        raise ValueError(f"threshold {threshold} outside [0, 1)")
    t = round(threshold * scale)
    # Exact grid only: 0.29 is accepted (29000 / 100000 is the same double),
    # 0.123456 is refused instead of silently proving "<= 0.12346".
    if t / scale != threshold:
        raise ValueError(f"threshold {threshold} is not a multiple of 1/{scale}")
    if not (0 <= t < scale):
        raise ValueError(f"threshold {threshold} outside [0, 1)")
    return t


def quantize_risk(risk: Any, scale: int = RISK_SCALE) -> int:
    """The single integer a risk score is committed as: ceil(risk * scale),
    computed exactly on the float's true binary value (no float multiply).

    Why ceil, exactly: for an integer threshold T, ceil(x) <= T holds
    exactly when x <= T. So "committed r <= T" matches "risk <= T/scale",
    which is the engine's own rule (REVIEW only when risk > threshold),
    with no rounding band. (round() turned 0.499996 into 50000 and floor
    would let a risk a hair above T prove "<= T".)

    Raises ValueError for anything that is not a finite number in [0, 1].
    """
    if not isinstance(risk, (int, float)) or isinstance(risk, bool):
        raise ValueError("risk must be a number")
    if not math.isfinite(risk):
        raise ValueError("risk must be finite")
    if not (0 <= risk <= 1):
        raise ValueError(f"risk {risk} outside [0, 1]")
    return math.ceil(Fraction(risk) * scale)


def engine_allows(risk: float, threshold: float) -> bool:
    """The engine's own rule, written once: an action goes to REVIEW only
    when risk > threshold, so "allowed on risk" is not (risk > threshold).
    The ledger's consistency guard compares quantize_risk against this."""
    return not (risk > threshold)


def risk_context(entry_id: str, commitment_record_hash: str, threshold_scaled: int, scale: int) -> bytes:
    return canonical_json({
        "claim": "risk_scaled <= threshold_scaled",
        "entry_id": entry_id,
        "commitment_record_hash": commitment_record_hash,
        "threshold_scaled": threshold_scaled,
        "scale": scale,
    })


def prove_risk_at_most(r_scaled: int, s_r: int, C_r: int, threshold_scaled: int, context: bytes,
                       rng: Optional[RandBelow] = None) -> RangeProof:
    """Prove r_scaled <= threshold_scaled. Pure CPU work: safe to run in a
    thread or process pool."""
    d = threshold_scaled - r_scaled
    if d < 0:
        raise ValueError("claim is false: risk is above the threshold; no proof built")
    C_d = fixed_pow(G, threshold_scaled) * pow(C_r, -1, P) % P  # = g^d h^(-s_r)
    return prove_range(d, (-s_r) % Q, C_d, context, rng)


def verify_risk_at_most(C_r: int, threshold_scaled: int, proof: RangeProof, context: bytes) -> bool:
    if not is_group_element(C_r):
        return False
    if not (is_strict_int(threshold_scaled) and 0 <= threshold_scaled < RISK_SCALE):
        return False
    C_d = fixed_pow(G, threshold_scaled) * pow(C_r, -1, P) % P
    return verify_range(C_d, proof, context)


# ============================================================================
# Signed-message framing (one key signs several record types)
# ============================================================================
# Every signature covers TAG + b"\0" + canonical JSON. The tag names the
# record type, so a signature over a commitment, an audit row or anything
# else the engine key signs can never be replayed as an attestation.

TAG_COMMITMENT = b"govkit.commitment.v2"
TAG_ATTESTATION = b"govkit.attest.v2"

RECORD_VERSION = 1  # the only "v" this verifier understands, for both record types


def signed_message(tag: bytes, body: Any) -> bytes:
    return tag + b"\0" + canonical_json(body)


def key_id_for_public_der(public_der: bytes) -> str:
    """Stable id for a signing key: "sha256:" + the first 32 hex characters of
    SHA-256 over the DER SubjectPublicKeyInfo. DER has one encoding per key,
    unlike PEM text (line endings, headers), so any implementation gets the
    same id. Same key after a restart -> same id; a rotated key -> a new one."""
    return "sha256:" + hashlib.sha256(public_der).hexdigest()[:32]


def key_id_for_public_pem(public_pem: bytes) -> str:
    """Key id for a PEM public key: parsed to DER first, so the PEM's
    formatting never changes the id."""
    from cryptography.hazmat.primitives import serialization
    key = serialization.load_pem_public_key(public_pem)
    der = key.public_bytes(serialization.Encoding.DER,
                           serialization.PublicFormat.SubjectPublicKeyInfo)
    return key_id_for_public_der(der)


# ============================================================================
# Strict parsing helpers
# ============================================================================

_HEX_RE = re.compile(r"(?:0|[1-9a-f][0-9a-f]*)")  # lowercase, no prefix/sign/space/leading zeros
_MAX_HEX = 520  # > 2048 bits / 4
_SIG_RE = re.compile(r"(?:[0-9a-f]{2})+")  # one spelling: lowercase, even length, no spaces
_MAX_SIG_HEX = 2048  # 8192-bit signatures; RSA-3072 is 768


def is_strict_int(x: Any) -> bool:
    return isinstance(x, int) and not isinstance(x, bool)


_HASH_RE = re.compile(r"[0-9a-f]{64}")


def _is_ms_timestamp(x: Any) -> bool:
    """created_at: a non-negative integer count of milliseconds. Never a
    float, so canonical JSON has no float formatting to disagree on."""
    return is_strict_int(x) and 0 <= x < 1 << 53


def parse_hex(x: Any) -> int:
    if not isinstance(x, str) or len(x) > _MAX_HEX or not _HEX_RE.fullmatch(x):
        raise ValueError("non-canonical hex")
    return int(x, 16)


# ============================================================================
# Record shapes: every field is known, nothing unsigned or unchecked rides along
# ============================================================================

BUNDLE_KEYS_RANGE = frozenset({"format", "attestation", "commitment"})
BUNDLE_KEYS_SIGNED = frozenset({"format", "attestation"})
ENVELOPE_KEYS = frozenset({"body", "signature"})
ATTESTATION_KEYS = frozenset({
    "v", "key_id", "attestation_id", "entry_id", "claim_type", "is_zero_knowledge",
    "scheme", "public_inputs", "proof", "commitment_record_hash", "created_at",
})
COMMITMENT_KEYS = frozenset({
    "v", "key_id", "scheme", "entry_id", "commitment", "scale", "k_bits",
    "audit_ref", "prev_record_hash", "created_at",
})
RISK_PUBLIC_INPUT_KEYS = frozenset({"claim", "threshold_scaled", "scale"})
RISK_CLAIM_TEXT = "risk_signal <= threshold"

# Signed (non-ZK) claim payloads: exact shapes, so a correctly signed payload
# still can't carry fields a verifier doesn't know or contradict itself.
POLICY_REDACTION_KEYS = frozenset({"entry_id", "claim", "rules_fired"})
REVIEW_APPROVAL_KEYS = frozenset({"entry_id", "resolved_by", "approved", "final_decision",
                                  "resolution_entry_id", "notes"})
_MAX_TEXT = 4096


def signed_payload_problem(claim_type: str, payload: Any) -> Optional[str]:
    """None if `payload` is a well-formed payload for `claim_type`, else a
    short description. Used by the verifier, and by the engine before it
    signs, so it never signs a payload no verifier would accept.

    policy_redaction: entry_id; claim = "redaction_applied" exactly when
      rules_fired is non-empty, else "no_pii_matched"; rules_fired = strictly
      increasing (sorted, no repeats) list of strings starting "pii:".
    review_approval: entry_id; resolved_by (non-empty string); approved
      (boolean); final_decision = "ALLOW" if approved else "BLOCK";
      resolution_entry_id (string or null); notes (string). Text fields are
      at most 4096 characters.
    """
    if not isinstance(payload, dict):
        return "payload is not an object"
    if not isinstance(payload.get("entry_id"), str) or not payload["entry_id"]:
        return "entry_id"
    if claim_type == "policy_redaction":
        if set(payload) != POLICY_REDACTION_KEYS:
            return "fields"
        rules = payload["rules_fired"]
        if not isinstance(rules, list) or not all(
                isinstance(r, str) and r.startswith("pii:") and len(r) <= _MAX_TEXT for r in rules):
            return "rules_fired"
        if any(a >= b for a, b in zip(rules, rules[1:])):
            return "rules_fired not sorted and unique"
        if payload["claim"] != ("redaction_applied" if rules else "no_pii_matched"):
            return "claim does not match rules_fired"
        return None
    if claim_type == "review_approval":
        if set(payload) != REVIEW_APPROVAL_KEYS:
            return "fields"
        if not isinstance(payload["resolved_by"], str) or not 0 < len(payload["resolved_by"]) <= _MAX_TEXT:
            return "resolved_by"
        if not isinstance(payload["approved"], bool):
            return "approved"
        if payload["final_decision"] != ("ALLOW" if payload["approved"] else "BLOCK"):
            return "final_decision does not match approved"
        rid = payload["resolution_entry_id"]
        if rid is not None and (not isinstance(rid, str) or not 0 < len(rid) <= _MAX_TEXT):
            return "resolution_entry_id"
        if not isinstance(payload["notes"], str) or len(payload["notes"]) > _MAX_TEXT:
            return "notes"
        return None
    return "unknown claim type"


# ============================================================================
# Standalone bundle verification (no engine, no database)
# ============================================================================

VerifySig = Callable[[bytes, bytes], bool]
# A verifier is either one function (one trusted key) or a keyring:
# {key_id: function}. With a keyring, each record is checked with the key
# its own key_id names; an unknown key_id is refused.
Verifier = Union[VerifySig, Mapping[str, VerifySig]]

CLAIM_SCHEMES = {
    "risk_threshold": SCHEME_RANGE,
    "policy_redaction": SCHEME_SIGNED,
    "review_approval": SCHEME_SIGNED,
}


def _fail(reason: str) -> Dict[str, Any]:
    return {"valid": False, "reason": reason}


def _check_sig(verifier: Verifier, tag: bytes, body: Dict[str, Any], sig_hex: Any) -> bool:
    try:
        if not isinstance(sig_hex, str) or len(sig_hex) > _MAX_SIG_HEX or not _SIG_RE.fullmatch(sig_hex):
            return False
        key_id = body.get("key_id")
        if not isinstance(key_id, str) or not key_id:
            return False
        if isinstance(verifier, Mapping):
            fn = verifier.get(key_id)
            if fn is None:
                return False
        else:
            fn = verifier
        # Only a literal True counts: a sloppy verifier returning 1 or "yes"
        # must not make a forgery pass.
        return fn(signed_message(tag, body), bytes.fromhex(sig_hex)) is True
    except Exception:
        return False


def _envelope(x: Any) -> Optional[Dict[str, Any]]:
    return x if isinstance(x, dict) and set(x) == ENVELOPE_KEYS and isinstance(x["body"], dict) else None


def verify_bundle(bundle: Dict[str, Any], verify_signature: Verifier, *,
                  expected_entry_id: str, expected_claim_type: str,
                  expected_threshold: Optional[float] = None) -> Dict[str, Any]:
    """
    Verify an exported attestation bundle against what the caller expects.

    verify_signature is either one function verify(message, sig) checking
    against the engine's PUBLIC key, or a keyring {key_id: function} so that
    bundles signed before a key rotation still verify. It must return the
    literal True for a valid signature. The algorithm is fixed by that
    function; nothing in the bundle can choose it.
    expected_entry_id and expected_claim_type are required: a bundle that is
    valid for some other entry or claim is not valid for yours.
    expected_threshold is required for risk_threshold claims: the proof must
    be for exactly that threshold, not merely "some" threshold.

    Every record has one exact shape and one version: unknown fields, unknown
    versions and unknown schemes are refused, even when correctly signed.

    "valid" means the engine really signed this statement; it says nothing
    about what the statement is. A review_approval bundle is valid whether
    the review approved or rejected: read payload["approved"] and
    payload["final_decision"] before acting on it.

    Returns {"valid": True, ...} or {"valid": False, "reason": ...}.
    Never raises on malformed input.
    """
    try:
        if not isinstance(expected_entry_id, str) or not expected_entry_id:
            return _fail("expected_entry_id is required")
        if expected_claim_type not in CLAIM_SCHEMES:
            return _fail("expected_claim_type is required and must be a known claim type")
        if not isinstance(bundle, dict) or bundle.get("format") != BUNDLE_FORMAT:
            return _fail("unknown bundle format")
        if set(bundle) not in (BUNDLE_KEYS_RANGE, BUNDLE_KEYS_SIGNED):
            return _fail("bundle has unexpected or missing fields")

        att = _envelope(bundle.get("attestation"))
        if att is None:
            return _fail("attestation body missing")
        body = att["body"]
        if set(body) != ATTESTATION_KEYS:
            return _fail("attestation has unexpected or missing fields")
        if not _check_sig(verify_signature, TAG_ATTESTATION, body, att["signature"]):
            return _fail("attestation signature invalid")
        if not is_strict_int(body["v"]) or body["v"] != RECORD_VERSION:
            return _fail("unsupported attestation version")

        entry_id = body["entry_id"]
        if entry_id != expected_entry_id:
            return _fail("attestation is for a different entry")
        claim_type = body["claim_type"]
        if claim_type != expected_claim_type:
            return _fail("attestation is for a different claim type")
        scheme = body["scheme"]
        if scheme != CLAIM_SCHEMES[claim_type]:
            return _fail("scheme does not match claim type")
        if set(bundle) != (BUNDLE_KEYS_RANGE if scheme == SCHEME_RANGE else BUNDLE_KEYS_SIGNED):
            return _fail("bundle has unexpected or missing fields")
        if body["is_zero_knowledge"] is not (scheme == SCHEME_RANGE):
            return _fail("is_zero_knowledge does not match the scheme")
        if not isinstance(body["attestation_id"], str) or not _is_ms_timestamp(body["created_at"]):
            return _fail("malformed attestation fields")

        if scheme == SCHEME_SIGNED:
            payload = body["public_inputs"]
            if not isinstance(payload, dict) or payload.get("entry_id") != entry_id:
                return _fail("signed payload does not match entry")
            if body["proof"] is not None or body["commitment_record_hash"] is not None:
                return _fail("signed attestation carries proof fields")
            if signed_payload_problem(claim_type, payload) is not None:
                return _fail("signed payload has the wrong shape")
            return {"valid": True, "claim_type": claim_type, "is_zero_knowledge": False,
                    "entry_id": entry_id, "key_id": body["key_id"], "payload": payload}

        # ---- risk_threshold (zero-knowledge) ----
        if expected_threshold is None:
            return _fail("expected_threshold is required for risk_threshold claims")
        want_t = scale_threshold(expected_threshold)

        com = _envelope(bundle.get("commitment"))
        if com is None:
            return _fail("commitment record missing")
        cbody = com["body"]
        if set(cbody) != COMMITMENT_KEYS:
            return _fail("commitment has unexpected or missing fields")
        if not _check_sig(verify_signature, TAG_COMMITMENT, cbody, com["signature"]):
            return _fail("commitment signature invalid")
        if not is_strict_int(cbody["v"]) or cbody["v"] != RECORD_VERSION:
            return _fail("unsupported commitment version")
        if cbody["scheme"] != SCHEME_RANGE:
            return _fail("commitment scheme does not match")
        if cbody["entry_id"] != entry_id:
            return _fail("commitment belongs to a different entry")
        if not (_is_ms_timestamp(cbody["created_at"])
                and (cbody["audit_ref"] is None or isinstance(cbody["audit_ref"], str))
                and isinstance(cbody["prev_record_hash"], str)
                and _HASH_RE.fullmatch(cbody["prev_record_hash"])):
            return _fail("malformed commitment fields")
        cr_hash = sha256_hex(canonical_json(cbody))
        if body["commitment_record_hash"] != cr_hash:
            return _fail("attestation does not reference this commitment")

        scale = cbody["scale"]
        if not (is_strict_int(scale) and scale == RISK_SCALE):
            return _fail("unsupported scale")
        if not is_strict_int(cbody["k_bits"]) or cbody["k_bits"] != K_BITS:
            return _fail("unsupported k_bits")

        pi = body["public_inputs"]
        if not isinstance(pi, dict) or set(pi) != RISK_PUBLIC_INPUT_KEYS:
            return _fail("malformed public inputs")
        if pi["claim"] != RISK_CLAIM_TEXT:
            return _fail("public inputs state a different claim")
        t_scaled = pi["threshold_scaled"]
        if not is_strict_int(t_scaled) or not is_strict_int(pi["scale"]) or pi["scale"] != scale:
            return _fail("malformed public inputs")
        if t_scaled != want_t:
            return _fail("proof is for a different threshold")

        # Step 12: any problem in here (shape, hex, group membership, the
        # equations) is one outcome, so independent verifiers agree on it.
        try:
            C_r = parse_hex(cbody["commitment"])
            proof = RangeProof.from_dict(body["proof"])
            ctx = risk_context(entry_id, cr_hash, t_scaled, scale)
            ok = verify_risk_at_most(C_r, t_scaled, proof, ctx)
        except Exception:
            ok = False
        if not ok:
            return _fail("range proof does not verify")

        return {
            "valid": True, "claim_type": claim_type, "is_zero_knowledge": True,
            "entry_id": entry_id, "claim": RISK_CLAIM_TEXT, "key_id": body["key_id"],
            "threshold": t_scaled / scale, "threshold_scaled": t_scaled, "scale": scale,
            "committed_at": cbody["created_at"],
        }
    except Exception as e:  # malformed input must never crash a verifier
        return _fail(f"malformed bundle: {type(e).__name__}")
