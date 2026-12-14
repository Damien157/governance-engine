"""
govkit.ledger — decision-time risk commitments, signed attestations, and the
ZK-enabled governance engine.

Flow
----
1. execute_governed_action() runs the normal governed decision (base class).
2. Straight after, before returning, it commits to the entry's risk score:
   C_r = g^r h^s. The commitment record {entry_id, C_r, scale, audit ref,
   prev_record_hash, created_at (integer ms)} is signed with the engine key and appended
   to a hash-chained, one-row-per-entry table. It can't be replaced later
   (UNIQUE entry_id) and the opening (r, s) never leaves this database.
3. Proofs (now or later) are built against that signed commitment and bound
   to it, the entry and the threshold. Every attestation is signed too.
4. verify_attestation() and exported bundles both go through
   security.verify_bundle(), so the engine and outside auditors run the
   same checks.

Proof work runs off the event loop. Database writes happen only on the
thread that calls the engine (the one that owns the sqlite connection).
"""

from __future__ import annotations

import asyncio
import json
import logging
import sqlite3
import threading
import time
import uuid
from concurrent.futures import Executor
from contextlib import contextmanager
from enum import Enum
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple

try:
    from .security import (
        BUNDLE_FORMAT, K_BITS, RISK_SCALE, SCHEME_RANGE, SCHEME_SIGNED,
        TAG_ATTESTATION, TAG_COMMITMENT, canonical_json, commit, prove_risk_at_most,
        RECORD_VERSION, engine_allows, key_id_for_public_pem, signed_payload_problem, quantize_risk,
        rand_scalar, risk_context, scale_threshold, sha256_hex,
        signed_message, verify_bundle,
    )
except ImportError:  # run as a flat folder
    from security import (  # type: ignore
        BUNDLE_FORMAT, K_BITS, RISK_SCALE, SCHEME_RANGE, SCHEME_SIGNED,
        TAG_ATTESTATION, TAG_COMMITMENT, canonical_json, commit, prove_risk_at_most,
        RECORD_VERSION, engine_allows, key_id_for_public_pem, signed_payload_problem, quantize_risk,
        rand_scalar, risk_context, scale_threshold, sha256_hex,
        signed_message, verify_bundle,
    )

# Prefer the unified engine. In the governance-engine repo, a bare
# `certified_governance` can resolve to the older v1.0 module in hais/.
try:
    from certified_governance_unified import CertifiedGovernanceEngine
except ImportError:
    from certified_governance import CertifiedGovernanceEngine  # type: ignore

logger = logging.getLogger("govkit.ledger")

GENESIS_HASH = "0" * 64


class ClaimType(Enum):
    RISK_THRESHOLD = "risk_threshold"       # zero-knowledge range proof
    POLICY_REDACTION = "policy_redaction"   # signed attestation, not ZK
    REVIEW_APPROVAL = "review_approval"     # signed attestation, not ZK


class ClaimRefused(ValueError):
    """The claim is false, not allowed, or can't be proven for this entry."""


def _public_pem(crypto: Any) -> bytes:
    """The engine key's public half as PEM, from either the real engine's
    CryptoEngine (public_pem) or a plain cryptography key (public_key)."""
    pem = getattr(crypto, "public_pem", None)
    if isinstance(pem, (bytes, bytearray)):
        return bytes(pem)
    from cryptography.hazmat.primitives import serialization
    return crypto.public_key.public_bytes(serialization.Encoding.PEM,
                                          serialization.PublicFormat.SubjectPublicKeyInfo)


def _rows(cursor) -> List[Dict[str, Any]]:
    cols = [c[0] for c in cursor.description]
    return [dict(zip(cols, row)) for row in cursor.fetchall()]


# ============================================================================
# Risk commitments: signed, hash-chained, one per entry, immutable
# ============================================================================

_COMMIT_ATTEMPTS = 5


@contextmanager
def _atomic(c: sqlite3.Connection, *, immediate: bool = True):
    """One govkit write on a connection that may be shared with the caller.

    No transaction open: start one (BEGIN IMMEDIATE takes the write lock
    before the chain head is read), commit on success, roll back on failure.

    Caller's transaction open: nest in a SAVEPOINT. Success releases it, so
    the write becomes durable when the CALLER commits (and disappears if the
    caller rolls back). Failure rolls back to the savepoint only. govkit never
    commits or rolls back work that isn't its own.
    """
    if c.in_transaction:
        name = f"govkit_{uuid.uuid4().hex}"
        c.execute(f"SAVEPOINT {name}")
        try:
            yield c
        except BaseException:
            c.execute(f"ROLLBACK TO SAVEPOINT {name}")
            c.execute(f"RELEASE SAVEPOINT {name}")
            raise
        c.execute(f"RELEASE SAVEPOINT {name}")
        return
    c.execute("BEGIN IMMEDIATE" if immediate else "BEGIN")
    try:
        yield c
        # Inside the try: a failed commit (locked, disk full) is rolled back,
        # never left open for the next write to mistake for the caller's.
        c.commit()
    except BaseException:
        if c.in_transaction:
            c.rollback()
        raise


def _is_retryable(e: Exception) -> bool:
    """A lost race, not a real conflict: another writer appended after the
    head we read (the unique link index fired), or the database was busy.
    A duplicate entry_id is NOT retryable: that entry is already committed."""
    msg = str(e)
    if isinstance(e, sqlite3.IntegrityError):
        return "idx_govkit_commit_prev" in msg
    return "locked" in msg or "busy" in msg


class RiskCommitmentStore:
    def __init__(self, conn_provider, signer, key_id: Optional[str] = None):
        # key_id goes into every signed record so keyring verifiers know which
        # key to use. The engine always passes it; a bare store (tests, tools)
        # may leave it None, and such records won't verify as bundles.
        self._conn = conn_provider
        self._sign = signer
        self._key_id = key_id
        self._lock = threading.Lock()
        c = self._conn()
        with _atomic(c, immediate=False):
            self._create_schema(c)

    @staticmethod
    def _create_schema(c: sqlite3.Connection) -> None:
        c.execute(
            """
            CREATE TABLE IF NOT EXISTS govkit_risk_commitments (
                seq          INTEGER PRIMARY KEY AUTOINCREMENT,
                entry_id     TEXT NOT NULL UNIQUE,
                body         TEXT NOT NULL,
                signature    TEXT NOT NULL,
                record_hash  TEXT NOT NULL UNIQUE,
                opening_r    INTEGER NOT NULL,   -- private: never exported
                opening_s    TEXT NOT NULL,      -- private: never exported
                created_at   REAL NOT NULL
            )
            """
        )
        # One successor per record: a second writer that read a stale head
        # cannot append a fork. An expression index works on tables created
        # by older versions too, with no schema migration.
        try:
            c.execute(
                "CREATE UNIQUE INDEX IF NOT EXISTS idx_govkit_commit_prev "
                "ON govkit_risk_commitments(json_extract(body, '$.prev_record_hash'))"
            )
        except sqlite3.IntegrityError:
            raise RuntimeError(
                "govkit_risk_commitments is already forked (two records share a "
                "predecessor); run verify_chain() and repair before starting"
            ) from None

    def create(self, entry_id: str, risk_signal: float,
               audit_ref: Optional[str] = None) -> Dict[str, Any]:
        # The range proof has no lower bound, so this check is what keeps a
        # "negative" risk out of the system: finite numbers in [0, 1] only.
        try:
            r = quantize_risk(risk_signal)
        except ValueError as e:
            raise ClaimRefused(f"risk_signal {risk_signal!r}: {e}; not committing") from None
        s = rand_scalar()
        C = commit(r, s)
        last_err: Optional[Exception] = None
        with self._lock:
            for attempt in range(_COMMIT_ATTEMPTS):
                c = self._conn()
                # Own transaction: BEGIN IMMEDIATE takes the write lock before
                # the head is read, so no other connection can append between
                # our read and our insert. Inside the caller's transaction: a
                # SAVEPOINT; the unique link index still refuses a fork, and a
                # lost race is retried with a fresh head. Either way a failure
                # undoes only govkit's own write, never the caller's.
                try:
                    with _atomic(c):
                        prev = self._read_head(c)
                        body = {
                            "v": RECORD_VERSION,
                            "key_id": self._key_id,
                            "scheme": SCHEME_RANGE,
                            "entry_id": entry_id,
                            "commitment": format(C, "x"),
                            "scale": RISK_SCALE,
                            "k_bits": K_BITS,
                            "audit_ref": audit_ref,
                            "prev_record_hash": prev,
                            "created_at": time.time_ns() // 1_000_000,  # integer ms: no float in signed bodies
                        }
                        enc = canonical_json(body)
                        rec_hash = sha256_hex(enc)
                        sig = self._sign(signed_message(TAG_COMMITMENT, body)).hex()
                        c.execute(
                            "INSERT INTO govkit_risk_commitments "
                            "(entry_id, body, signature, record_hash, opening_r, opening_s, created_at) "
                            "VALUES (?, ?, ?, ?, ?, ?, ?)",
                            (entry_id, enc.decode(), sig, rec_hash, r, format(s, "x"), body["created_at"]),
                        )
                    return {"body": body, "signature": sig, "record_hash": rec_hash}
                except (sqlite3.IntegrityError, sqlite3.OperationalError) as e:
                    if not _is_retryable(e):
                        raise  # e.g. this entry_id is already committed
                    last_err = e
                    time.sleep(0.005 * (2 ** attempt))
        raise RuntimeError(
            f"commitment for {entry_id} lost the race {_COMMIT_ATTEMPTS} times: {last_err}")

    @staticmethod
    def _read_head(c) -> str:
        last = c.execute(
            "SELECT record_hash FROM govkit_risk_commitments ORDER BY seq DESC LIMIT 1"
        ).fetchone()
        return last[0] if last else GENESIS_HASH

    def head(self) -> Dict[str, Any]:
        """Current head and record count: the values to anchor off-box
        (e.g. with the Rekor anchoring) and pass back to verify_chain()."""
        c = self._conn()
        n = c.execute("SELECT COUNT(*) FROM govkit_risk_commitments").fetchone()[0]
        last = c.execute(
            "SELECT record_hash FROM govkit_risk_commitments ORDER BY seq DESC LIMIT 1"
        ).fetchone()
        return {"head": last[0] if last else GENESIS_HASH, "records": n}

    def record_hashes(self) -> List[str]:
        """Every record hash, oldest first: what an off-box anchor compares."""
        return [r[0] for r in self._conn().execute(
            "SELECT record_hash FROM govkit_risk_commitments ORDER BY seq ASC").fetchall()]

    def get_public(self, entry_id: str) -> Optional[Dict[str, Any]]:
        rows = _rows(self._conn().execute(
            "SELECT body, signature, record_hash FROM govkit_risk_commitments WHERE entry_id = ?",
            (entry_id,),
        ))
        if not rows:
            return None
        return {"body": json.loads(rows[0]["body"]), "signature": rows[0]["signature"],
                "record_hash": rows[0]["record_hash"]}

    def get_opening(self, entry_id: str) -> Optional[Tuple[int, int]]:
        row = self._conn().execute(
            "SELECT opening_r, opening_s FROM govkit_risk_commitments WHERE entry_id = ?",
            (entry_id,),
        ).fetchone()
        return (int(row[0]), int(row[1], 16)) if row else None

    def verify_chain(self, verify_sig, expected_head: Optional[str] = None,
                     expected_records: Optional[int] = None,
                     allow_newer: bool = False) -> Dict[str, Any]:
        """Walk the whole chain: hashes, links, signatures, and that each
        stored opening still matches its commitment.

        A hash chain alone cannot tell that its newest records were deleted.
        Pass expected_head / expected_records from an off-box anchor to catch
        that; without them a "valid" result says nothing about truncation
        (the result says so in "truncation_checked").

        allow_newer=False (default): the chain must END at the anchor, exactly
        the anchored state. allow_newer=True: the anchored head must still be
        at its position and nothing before it may change, but records added
        since the anchor are fine (reported as records_after_anchor). Use it
        between anchors; the off-box verifier in govkit.anchoring has the same
        prefix rule plus a max_unanchored_rows limit.

        Never raises: a corrupt row is reported as invalid.
        """
        prev = GENESIS_HASH
        n = 0
        hashes: List[str] = []
        rows = _rows(self._conn().execute(
            "SELECT * FROM govkit_risk_commitments ORDER BY seq ASC"
        ))
        for row in rows:
            seq = row.get("seq")
            try:
                body = json.loads(row["body"])
                if not isinstance(body, dict):
                    raise ValueError("body is not an object")
                enc = canonical_json(body)
                if enc.decode() != row["body"]:
                    return {"valid": False, "seq": seq, "reason": "non-canonical body"}
                if sha256_hex(enc) != row["record_hash"]:
                    return {"valid": False, "seq": seq, "reason": "hash mismatch"}
                if body.get("prev_record_hash") != prev:
                    return {"valid": False, "seq": seq, "reason": "broken link"}
                if body.get("entry_id") != row["entry_id"]:
                    return {"valid": False, "seq": seq, "reason": "entry mismatch"}
                if verify_sig(signed_message(TAG_COMMITMENT, body),
                              bytes.fromhex(row["signature"])) is not True:
                    return {"valid": False, "seq": seq, "reason": "bad signature"}
                if commit(int(row["opening_r"]), int(row["opening_s"], 16)) != int(body["commitment"], 16):
                    return {"valid": False, "seq": seq, "reason": "opening mismatch"}
            except Exception as e:
                return {"valid": False, "seq": seq, "reason": f"malformed row ({type(e).__name__})"}
            prev = row["record_hash"]
            hashes.append(prev)
            n += 1
        checked = expected_head is not None or expected_records is not None
        if allow_newer and checked:
            if expected_records is not None:
                if n < expected_records:
                    return {"valid": False, "reason": f"record count {n} < anchored {expected_records} (truncated)",
                            "records": n, "head": prev}
                at = hashes[expected_records - 1] if expected_records else GENESIS_HASH
                if expected_head is not None and at != expected_head:
                    return {"valid": False, "reason": "anchored head is not at its anchored position",
                            "records": n, "head": prev}
                after = n - expected_records
            else:
                if expected_head != GENESIS_HASH and expected_head not in hashes:
                    return {"valid": False, "reason": "anchored head is not in the chain",
                            "records": n, "head": prev}
                after = n - (hashes.index(expected_head) + 1 if expected_head in hashes else 0)
            return {"valid": True, "records": n, "head": prev, "truncation_checked": True,
                    "records_after_anchor": after}
        if expected_records is not None and n != expected_records:
            return {"valid": False, "reason": f"record count {n} != anchored {expected_records} (truncated or extended)",
                    "records": n, "head": prev}
        if expected_head is not None and prev != expected_head:
            return {"valid": False, "reason": "head does not match the anchored head",
                    "records": n, "head": prev}
        return {"valid": True, "records": n, "head": prev,
                "truncation_checked": expected_head is not None or expected_records is not None}


# ============================================================================
# Attestations: every row is a signed envelope
# ============================================================================

class AttestationStore:
    def __init__(self, conn_provider, signer, key_id: Optional[str] = None):
        self._conn = conn_provider
        self._sign = signer
        self._key_id = key_id
        self._lock = threading.Lock()
        c = self._conn()
        with _atomic(c, immediate=False):
            self._create_schema(c)

    @staticmethod
    def _create_schema(c: sqlite3.Connection) -> None:
        c.execute(
            """
            CREATE TABLE IF NOT EXISTS govkit_attestations (
                attestation_id TEXT PRIMARY KEY,
                entry_id       TEXT NOT NULL,
                claim_type     TEXT NOT NULL,
                claim_key      TEXT NOT NULL,
                body           TEXT NOT NULL,
                signature      TEXT NOT NULL,
                created_at     REAL NOT NULL,
                UNIQUE (entry_id, claim_type, claim_key)
            )
            """
        )
        c.execute("CREATE INDEX IF NOT EXISTS idx_govkit_att_entry ON govkit_attestations(entry_id)")

    def store(self, entry_id: str, claim_type: ClaimType, claim_key: str, scheme: str,
              public_inputs: Dict[str, Any], proof: Optional[Dict[str, Any]],
              commitment_record_hash: Optional[str]) -> str:
        att_id = str(uuid.uuid4())
        body = {
            "v": RECORD_VERSION,
            "key_id": self._key_id,
            "attestation_id": att_id,
            "entry_id": entry_id,
            "claim_type": claim_type.value,
            "is_zero_knowledge": scheme == SCHEME_RANGE,
            "scheme": scheme,
            "public_inputs": public_inputs,
            "proof": proof,
            "commitment_record_hash": commitment_record_hash,
            "created_at": time.time_ns() // 1_000_000,  # integer ms: no float in signed bodies
        }
        enc = canonical_json(body)
        sig = self._sign(signed_message(TAG_ATTESTATION, body)).hex()
        with self._lock:
            c = self._conn()
            try:
                with _atomic(c, immediate=False):
                    c.execute(
                        "INSERT INTO govkit_attestations "
                        "(attestation_id, entry_id, claim_type, claim_key, body, signature, created_at) "
                        "VALUES (?, ?, ?, ?, ?, ?, ?)",
                        (att_id, entry_id, claim_type.value, claim_key, enc.decode(), sig, body["created_at"]),
                    )
            except sqlite3.IntegrityError as e:
                if "UNIQUE" in str(e):
                    raise ClaimRefused(
                        f"{claim_type.value} already attested for this entry ({claim_key})"
                    ) from None
                raise
        return att_id

    def find(self, entry_id: str, claim_type: ClaimType, claim_key: str) -> Optional[str]:
        row = self._conn().execute(
            "SELECT attestation_id FROM govkit_attestations "
            "WHERE entry_id = ? AND claim_type = ? AND claim_key = ?",
            (entry_id, claim_type.value, claim_key),
        ).fetchone()
        return row[0] if row else None

    def get(self, attestation_id: str) -> Optional[Dict[str, Any]]:
        rows = _rows(self._conn().execute(
            "SELECT * FROM govkit_attestations WHERE attestation_id = ?", (attestation_id,)
        ))
        return rows[0] if rows else None

    def list_for_entry(self, entry_id: str) -> List[Dict[str, Any]]:
        out = []
        for r in _rows(self._conn().execute(
            "SELECT * FROM govkit_attestations WHERE entry_id = ? ORDER BY created_at ASC",
            (entry_id,),
        )):
            body = json.loads(r["body"])
            out.append({
                "attestation_id": r["attestation_id"],
                "entry_id": r["entry_id"],
                "claim_type": r["claim_type"],
                "is_zero_knowledge": body.get("is_zero_knowledge", False),
                "public_inputs": body.get("public_inputs"),
                "created_at": r["created_at"],
                "verified": False,  # listing is unverified; call verify_attestation()
            })
        return out


# ============================================================================
# Engine
# ============================================================================

class ZKEnhancedGovernanceEngine(CertifiedGovernanceEngine):
    """
    CertifiedGovernanceEngine plus decision-time risk commitments and opt-in
    proofs. Proof work never changes or blocks a governance decision.

    Config keys (all optional):
      zk_commit_risk         bool, default True. Commit to every entry's risk.
                             Without a commitment, no risk proof can exist.
      zk_allowed_thresholds  list of floats, default [risk_review_threshold].
                             Proving against arbitrary thresholds would let
                             a caller binary-search the hidden score.
      zk_executor            concurrent.futures.Executor for proof work.
                             Default: the loop's thread pool. A process pool
                             keeps the event loop more responsive (the
                             bignum maths holds the GIL).
    """

    def __init__(self, config: Optional[Dict[str, Any]] = None, crypto: Any = None):
        cfg_in = dict(config or {})
        # A signing key can be injected (tests, restarts with a known key),
        # either as the argument or as config["crypto"], like the base engine's
        # own crypto= injection point. It is never left inside the config.
        crypto = crypto if crypto is not None else cfg_in.pop("crypto", None)
        cfg_in.pop("crypto", None)
        # Refuse a bad review threshold before the base engine opens any files.
        if "risk_review_threshold" in cfg_in:
            scale_threshold(cfg_in["risk_review_threshold"])
        if crypto is not None:
            super().__init__(cfg_in, crypto=crypto)
        else:
            super().__init__(cfg_in)
        scale_threshold(self.config["risk_review_threshold"])  # the default too
        self.key_id = key_id_for_public_pem(_public_pem(self.crypto))
        conn = lambda: self.storage.conn  # noqa: E731
        self.commitments = RiskCommitmentStore(conn, self.crypto.sign, self.key_id)
        self.attestations = AttestationStore(conn, self.crypto.sign, self.key_id)
        self._proof_tasks: Set[asyncio.Task] = set()
        cfg = self.config
        self._commit_risk = bool(cfg.get("zk_commit_risk", True))
        thresholds = cfg.get("zk_allowed_thresholds") or [cfg["risk_review_threshold"]]
        self._allowed_t = {scale_threshold(t) for t in thresholds}
        # Every float threshold the engine might compare against: the review
        # threshold and every provable one. Used by _check_consistent().
        self._compare_thresholds = sorted({float(t) for t in thresholds}
                                          | {float(cfg["risk_review_threshold"])})
        self._executor: Optional[Executor] = cfg.get("zk_executor")

    # ------------------------------------------------------------------
    # Governed action
    # ------------------------------------------------------------------

    async def execute_governed_action(
        self,
        intent: Dict[str, Any],
        token: str,
        trace_id: Optional[str] = None,
        environment_id: str = "default",
        generate_proofs: bool = False,
        proof_claims: Optional[List[str]] = None,
        risk_threshold: Optional[float] = None,
        proof_mode: str = "background",
        approval_voucher: Optional[str] = None,
    ) -> Dict[str, Any]:
        """
        proof_mode:
          "background" (default): returns at once; attestations land shortly
              after. response["attestations"] = {"pending": [...]}.
          "sync": waits for the proofs (still computed off the event loop)
              and returns their ids. Use for scripts and tests.

        approval_voucher is passed straight to the base engine, which owns
        everything about it: verification, the v3 ceiling (capped at the risk
        block threshold), a policy BLOCK beating the voucher, and single use.
        govkit adds no voucher logic. A vouchered decision is committed like
        any other, and a risk proof is made only when "risk <= threshold" is
        true: an ALLOW the voucher forced above the threshold gets a
        commitment but no proof (the claim is refused, never faked).
        """
        if proof_mode not in ("background", "sync"):
            raise ValueError(f"unknown proof_mode: {proof_mode!r}")

        response = await super().execute_governed_action(
            intent, token, trace_id=trace_id, environment_id=environment_id,
            approval_voucher=approval_voucher,
        )
        result = response.get("result") or {}
        entry_id = result.get("entry_id")
        if not entry_id:
            return response

        risk_signal = result.get("risk_signal")
        commit_conflict = False
        if self._commit_risk and risk_signal is not None:
            try:
                existing = self.commitments.get_public(entry_id)
                if existing is not None:
                    # A cached ALLOW returns the same entry again. It was
                    # committed the first time; reuse that, don't recommit,
                    # but only if this is the same risk. Otherwise refuse, and
                    # no risk proof is made on this call.
                    opening = self.commitments.get_opening(entry_id)
                    try:
                        same = opening is not None and quantize_risk(risk_signal) == opening[0]
                    except ValueError:
                        same = False
                    if not same:
                        commit_conflict = True
                        raise ClaimRefused("entry already committed to a different risk")
                    response["risk_commitment"] = existing["record_hash"]
                    response["risk_commitment_reused"] = True
                else:
                    self._check_consistent(risk_signal)
                    rec = self.commitments.create(
                        entry_id, risk_signal, audit_ref=self._audit_ref(result, entry_id))
                    response["risk_commitment"] = rec["record_hash"]
            except Exception as e:  # never affects the decision
                logger.error("risk commitment for %s failed: %s", entry_id, e)
                response["risk_commitment_error"] = str(e)

        if not generate_proofs:
            return response

        claims = list(proof_claims or [ClaimType.RISK_THRESHOLD.value])
        conflict_errors: List[str] = []
        if commit_conflict and ClaimType.RISK_THRESHOLD.value in claims:
            claims = [c for c in claims if c != ClaimType.RISK_THRESHOLD.value]
            conflict_errors.append(f"{ClaimType.RISK_THRESHOLD.value}: entry already committed to a different risk")
        threshold = risk_threshold if risk_threshold is not None else self.config["risk_review_threshold"]
        policy_reasons = list(result.get("policy_reasons") or [])

        if proof_mode == "sync":
            generated, errors = await self._run_claims(entry_id, claims, policy_reasons, threshold)
            response["attestations"] = {"generated": generated, "errors": conflict_errors + errors}
        else:
            task = asyncio.get_running_loop().create_task(
                self._run_claims_logged(entry_id, claims, policy_reasons, threshold)
            )
            self._proof_tasks.add(task)               # keep a strong reference
            task.add_done_callback(self._proof_tasks.discard)
            response["attestations"] = {"pending": claims, "entry_id": entry_id}
            if conflict_errors:
                response["attestations"]["errors"] = conflict_errors
        return response

    def _check_consistent(self, risk_signal: Any) -> None:
        """Fail closed if the committed integer would answer "at or below the
        threshold?" differently from the engine's own rule at any threshold
        it uses. The engine sends an action to REVIEW when
        `risk_signal > threshold`, so "allowed on risk" is
        `not (risk_signal > t)`. If the two disagree, no commitment is made,
        so no proof can ever contradict the decision.

        With exact ceil quantisation this only trips when risk equals a
        threshold whose float sits slightly above its decimal value (e.g.
        risk == 0.1 with a 0.1 threshold). If the engine's rule ever changes,
        this check must change with it.
        """
        try:
            r = quantize_risk(risk_signal)
        except ValueError:
            return  # create() refuses it with the proper message
        for t in self._compare_thresholds:
            if engine_allows(risk_signal, t) != (r <= scale_threshold(t)):
                raise ClaimRefused(
                    f"risk {risk_signal!r} quantises to {r}, which disagrees with the "
                    f"engine's own rule at threshold {t}; not committing"
                )

    def _audit_ref(self, result: Dict[str, Any], entry_id: str) -> Optional[str]:
        """The audit row's hash, so the signed commitment names the exact
        audit entry it belongs to. The engine's result doesn't carry it, so
        read it from the engine's own audit_log table."""
        ref = result.get("entry_hash") or result.get("hash")
        if ref:
            return ref
        try:
            row = self.storage.conn.execute(
                "SELECT entry_hash FROM audit_log WHERE id = ?", (entry_id,)
            ).fetchone()
            return row[0] if row else None
        except Exception:
            return None  # e.g. a test stub without an audit_log table

    async def drain_proofs(self, timeout: Optional[float] = None) -> None:
        """Wait for background proofs to finish (call on shutdown)."""
        if self._proof_tasks:
            await asyncio.wait(set(self._proof_tasks), timeout=timeout)

    async def prove_risk_threshold(self, entry_id: str, threshold: Optional[float] = None) -> str:
        """On-demand proof for an earlier entry, from its stored commitment."""
        t = threshold if threshold is not None else self.config["risk_review_threshold"]
        return await self._prove_risk(entry_id, t)

    # ------------------------------------------------------------------
    # Claim execution
    # ------------------------------------------------------------------

    async def _run_claims(self, entry_id: str, claims: Iterable[str],
                          policy_reasons: List[str], threshold: float) -> Tuple[List[str], List[str]]:
        ids, errors = [], []
        for claim in claims:
            try:
                if claim == ClaimType.RISK_THRESHOLD.value:
                    ids.append(await self._prove_risk(entry_id, threshold))
                elif claim == ClaimType.POLICY_REDACTION.value:
                    ids.append(self._attest_policy_redaction(entry_id, policy_reasons))
                else:
                    errors.append(f"unknown claim type: {claim}")
            except ClaimRefused as e:
                errors.append(f"{claim}: {e}")
            except Exception as e:
                logger.exception("proof for %s/%s failed", entry_id, claim)
                errors.append(f"{claim}: internal error ({type(e).__name__})")
        return ids, errors

    async def _run_claims_logged(self, *args) -> None:
        try:
            ids, errors = await self._run_claims(*args)
            if errors:
                logger.warning("background proofs for %s: %s", args[0], errors)
        except Exception:
            logger.exception("background proofs for %s crashed", args[0])

    async def _prove_risk(self, entry_id: str, threshold: float) -> str:
        t_scaled = scale_threshold(threshold)
        if t_scaled not in self._allowed_t:
            raise ClaimRefused(
                f"threshold {threshold} is not in zk_allowed_thresholds"
            )
        rec = self.commitments.get_public(entry_id)
        opening = self.commitments.get_opening(entry_id)
        if rec is None or opening is None:
            raise ClaimRefused("no decision-time risk commitment for this entry")
        r, s = opening
        if r > t_scaled:
            raise ClaimRefused("claim is false: risk was above the threshold")
        existing = self.attestations.find(entry_id, ClaimType.RISK_THRESHOLD, f"t={t_scaled}")
        if existing is not None:
            return existing  # idempotent: same entry + threshold -> same attestation

        C_r = int(rec["body"]["commitment"], 16)
        scale = rec["body"]["scale"]
        ctx = risk_context(entry_id, rec["record_hash"], t_scaled, scale)

        # CPU-heavy, DB-free: off the event loop.
        loop = asyncio.get_running_loop()
        proof = await loop.run_in_executor(
            self._executor, prove_risk_at_most, r, s, C_r, t_scaled, ctx
        )
        # Back on the caller's thread for the sqlite write.
        return self.attestations.store(
            entry_id=entry_id,
            claim_type=ClaimType.RISK_THRESHOLD,
            claim_key=f"t={t_scaled}",
            scheme=SCHEME_RANGE,
            public_inputs={"claim": "risk_signal <= threshold",
                           "threshold_scaled": t_scaled, "scale": scale},
            proof=proof.to_dict(),
            commitment_record_hash=rec["record_hash"],
        )

    def _attest_policy_redaction(self, entry_id: str, policy_reasons: List[str]) -> str:
        """Signed statement of which PII rules fired. Not ZK: it certifies
        what the engine recorded, not that redaction was correct."""
        existing = self.attestations.find(entry_id, ClaimType.POLICY_REDACTION, "policy")
        if existing is not None:
            return existing
        pii = sorted({r for r in policy_reasons if isinstance(r, str) and r.startswith("pii:")})
        payload = {
            "entry_id": entry_id,
            "claim": "redaction_applied" if pii else "no_pii_matched",
            "rules_fired": pii,
        }
        problem = signed_payload_problem(ClaimType.POLICY_REDACTION.value, payload)
        if problem:
            raise ClaimRefused(f"policy_redaction payload would not verify ({problem}); not signing")
        return self.attestations.store(
            entry_id=entry_id, claim_type=ClaimType.POLICY_REDACTION, claim_key="policy",
            scheme=SCHEME_SIGNED, public_inputs=payload, proof=None, commitment_record_hash=None,
        )

    def resolve_review(self, entry_id: str, resolved_by: str, approve: bool,
                       notes: str = "", generate_proof: bool = False, **kwargs: Any) -> Dict[str, Any]:
        # **kwargs (e.g. the engine's voucher_ttl_seconds) pass straight through.
        result = super().resolve_review(entry_id, resolved_by, approve, notes, **kwargs)
        if generate_proof:
            # Note: the attestation is valid for rejections too. Verifiers must
            # read payload["approved"]; "valid" only means the engine said it.
            try:  # the review is already resolved; a failure here must not raise
                payload = {
                    "entry_id": entry_id,
                    "resolved_by": resolved_by,
                    "approved": bool(approve),
                    "final_decision": result.get("final_decision"),
                    "resolution_entry_id": result.get("resolution_entry_id"),
                    "notes": notes,
                }
                problem = signed_payload_problem(ClaimType.REVIEW_APPROVAL.value, payload)
                if problem:
                    raise ClaimRefused(f"review_approval payload would not verify ({problem}); not signing")
                key = f"review:{result.get('resolution_entry_id') or uuid.uuid4()}"
                result["attestation_id"] = self.attestations.store(
                    entry_id=entry_id, claim_type=ClaimType.REVIEW_APPROVAL, claim_key=key,
                    scheme=SCHEME_SIGNED, public_inputs=payload, proof=None,
                    commitment_record_hash=None,
                )
            except Exception as e:
                logger.error("review attestation for %s failed: %s", entry_id, e)
                result["attestation_error"] = str(e)
        return result

    # ------------------------------------------------------------------
    # Verification and export
    # ------------------------------------------------------------------

    def list_attestations(self, entry_id: str) -> List[Dict[str, Any]]:
        return self.attestations.list_for_entry(entry_id)

    def export_attestation_bundle(self, attestation_id: str) -> Optional[Dict[str, Any]]:
        """Self-contained bundle for a third party. Contains no openings."""
        row = self.attestations.get(attestation_id)
        if row is None:
            return None
        body = json.loads(row["body"])
        bundle: Dict[str, Any] = {
            "format": BUNDLE_FORMAT,
            "attestation": {"body": body, "signature": row["signature"]},
        }
        if body.get("scheme") == SCHEME_RANGE:
            rec = self.commitments.get_public(row["entry_id"])
            if rec is not None:
                bundle["commitment"] = {"body": rec["body"], "signature": rec["signature"]}
        return bundle

    def verify_attestation(self, attestation_id: str,
                           expected_threshold: Optional[float] = None) -> Dict[str, Any]:
        """Re-verify a stored attestation with the same checks an outside
        auditor runs. For risk claims, expected_threshold defaults to the
        attestation's own threshold, but only if it is one this engine allows."""
        row = self.attestations.get(attestation_id)
        if row is None:
            if self._legacy_exists(attestation_id):
                return {"valid": False, "reason": "legacy v1 attestation: not bound to the "
                        "decision and forgeable; regenerate it"}
            return {"valid": False, "reason": "attestation not found"}
        bundle = self.export_attestation_bundle(attestation_id)
        body = bundle["attestation"]["body"]
        if body.get("attestation_id") != attestation_id:
            return {"valid": False, "reason": "row/body id mismatch"}
        if row["claim_type"] == ClaimType.RISK_THRESHOLD.value and expected_threshold is None:
            t = (body.get("public_inputs") or {}).get("threshold_scaled")
            if t not in self._allowed_t:
                return {"valid": False, "reason": "threshold is not one this engine allows"}
            expected_threshold = t / RISK_SCALE
        return verify_bundle(
            bundle, self.crypto.verify,
            expected_entry_id=row["entry_id"],
            expected_claim_type=row["claim_type"],
            expected_threshold=expected_threshold,
        )

    def commitment_anchor(self, sink: Any, anchor_key: Any, *, chain_id: Optional[str] = None,
                          other_anchor_pems: Iterable[bytes] = ()) -> Any:
        """Off-box anchoring of the commitment chain with the repo's existing
        anchoring framework (Rekor / git / S3 sinks). See govkit.anchoring.
        anchor_key must be ECDSA P-256 and separate from the engine key (and
        should be separate from the audit-log anchor key: pass that key's
        public PEM in other_anchor_pems to have sharing refused)."""
        try:
            from .anchoring import CommitmentChainAnchor, default_chain_id
        except ImportError:  # flat folder
            from anchoring import CommitmentChainAnchor, default_chain_id  # type: ignore
        return CommitmentChainAnchor(
            self.commitments, self.crypto.verify, _public_pem(self.crypto), sink, anchor_key,
            chain_id=chain_id or default_chain_id(self.config.get("db_path")),
            other_anchor_pems=tuple(other_anchor_pems),
        )

    def commitment_chain_head(self) -> Dict[str, Any]:
        return self.commitments.head()

    def verify_commitment_chain(self, expected_head: Optional[str] = None,
                                expected_records: Optional[int] = None,
                                allow_newer: bool = False) -> Dict[str, Any]:
        return self.commitments.verify_chain(self.crypto.verify, expected_head, expected_records,
                                             allow_newer)

    def _legacy_exists(self, attestation_id: str) -> bool:
        try:
            return self.storage.conn.execute(
                "SELECT 1 FROM zk_attestations WHERE attestation_id = ?", (attestation_id,)
            ).fetchone() is not None
        except Exception:
            return False
