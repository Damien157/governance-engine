"""Evidence for the tests is produced by the REAL engine and the engine's own
anchor publisher. The verifier under test (src/haven_uev) never imports
either."""
from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import logging
import shutil
import sqlite3
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Dict, Optional

import certified_governance_unified as cg
import pytest
from haven_uev import AnchorKey, AuditKey, PolicyRegistry, TrustInputs, assess, load

from governed_stack.anchor_key import AnchorSigningKey
from governed_stack.audit_anchor import AnchorPublisher, LocalAppendOnlyFileSink

logging.disable(logging.CRITICAL)

ROOT_DIR = Path(__file__).resolve().parents[3]   # the governance-engine repo
ENGINE_INTENT = {"action": "export", "scope": "partial"}
SECOND_INTENT = {"action": "export", "scope": "quarterly"}
BLOCKED_INTENT = {"action": "shell", "command": "rm -rf /"}
CHAIN_ID = "test-chain"


@dataclass
class World:
    dir: Path
    db: str
    eng: Any
    reviewer: str
    operator: str
    anchor_key: AnchorSigningKey
    sink: LocalAppendOnlyFileSink
    ids: Dict[str, str]

    # ---- evidence production ------------------------------------------------
    def engine_run(self, intent: Optional[Dict[str, Any]] = None, **kw) -> Dict[str, Any]:
        return asyncio.run(self.eng.execute_governed_action(
            intent or ENGINE_INTENT, self.operator, **kw))["result"]

    def review(self, intent: Dict[str, Any]) -> str:
        r = self.engine_run(intent)
        assert r["decision"] == "REVIEW", r
        return r["entry_id"]

    def approve(self, review_id: str, verified: bool = True) -> Dict[str, Any]:
        kw: Dict[str, Any] = {"voucher_ttl_seconds": 600}
        if verified:
            kw.update(reviewer_token=self.reviewer, approver_roles={"reviewer"})
        return self.eng.resolve_review(review_id, "aoife", True, **kw)

    def publish_anchor(self) -> None:
        AnchorPublisher(self.db, self.sink, self.anchor_key, self.eng.crypto.provider,
                        chain_id=CHAIN_ID).publish()

    def log(self, intent: Any, decision: str, metadata: Dict[str, Any], **kw) -> str:
        """Write a validly signed row with chosen content: simulates an engine
        bug or a compromised process that holds the audit key."""
        return self.eng.storage.log_decision(
            intent=intent, decision=decision, result="crafted", verification_score=0.0,
            risk_signal=0.0, anomaly_signal=0.0, policy_reasons=kw.pop("reasons", []),
            metadata=metadata, **kw)

    def row(self, entry_id: str) -> Dict[str, Any]:
        r = self.eng.storage.conn.execute(
            "SELECT * FROM audit_log WHERE id = ?", (entry_id,)).fetchone()
        out = dict(r)
        out["metadata"] = json.loads(out["metadata"])
        out["intent"] = json.loads(base64.b64decode(json.loads(out["intent_envelope"])["data"]))
        return out

    # ---- trust inputs -------------------------------------------------------
    def policy_doc(self) -> Dict[str, Any]:
        c = self.eng.config
        return {
            "engine_thresholds": [{
                "integrity_block_threshold": c["integrity_block_threshold"],
                "risk_block_threshold": c["risk_block_threshold"],
                "risk_review_threshold": c["risk_review_threshold"],
                "flow_review_utilization": 0.9,
                "voucher_risk_ceiling": (c["risk_block_threshold"]
                                         if c.get("voucher_risk_ceiling") is None
                                         else c["voucher_risk_ceiling"]),
            }],
            "approver_roles": ["reviewer"],
        }

    def trust(self, **over: Any) -> TrustInputs:
        kw: Dict[str, Any] = dict(
            audit_keys=[AuditKey.from_pem(self.eng.crypto.public_pem)],
            anchor_keys=[AnchorKey.from_pem(self.anchor_key.public_pem)],
            anchors=self.sink.read_all(),
            policy=PolicyRegistry.from_json(self.policy_doc()),
            expected_chain_id=CHAIN_ID,
        )
        kw.update(over)
        return TrustInputs(**kw)

    def copy(self) -> str:
        """A checkpointed copy of the DB to damage."""
        self.eng.storage.conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        dst = str(self.dir / f"copy-{time.monotonic_ns()}.db")
        shutil.copyfile(self.db, dst)
        return dst

    def assess(self, db: Optional[str] = None, now: Optional[float] = None, **trust_over: Any):
        rep = assess(load(db or self.db), self.trust(**trust_over),
                     clock=(lambda: now) if now is not None else time.time)
        return rep, {c["id"]: c for c in rep["checks"]}


def build(tmp: Path, before_anchor: Optional[Callable[[World], None]] = None,
          evidence: bool = True) -> World:
    crypto = cg.CryptoEngine(private_key_path=str(tmp / "audit.pem"))
    db = str(tmp / "audit.db")
    eng = cg.CertifiedGovernanceEngine(
        {"db_path": db, "cache_ttl_seconds": 0, "log_level": 50,
         "risk_review_threshold": 0.01, "risk_block_threshold": 0.99},
        crypto=crypto)
    w = World(tmp, db, eng,
              eng.security.generate_token("aoife", "reviewer"),
              eng.security.generate_token("agent", "operator"),
              AnchorSigningKey.generate(), LocalAppendOnlyFileSink(str(tmp / "anchors.jsonl")), {})
    if not evidence:
        return w
    # REVIEW -> verified approval -> one ALLOW, twice; and a BLOCK.
    for tag, intent in (("1", ENGINE_INTENT), ("2", SECOND_INTENT)):
        rid = w.review(intent)
        res = w.approve(rid)
        a = w.engine_run(intent, approval_voucher=res["approval_voucher"])
        assert a["decision"] == "ALLOW", a
        w.ids.update({f"review{tag}": rid, f"allow{tag}": a["entry_id"],
                      f"resolution{tag}": res["resolution_entry_id"]})
    b = w.engine_run(BLOCKED_INTENT)
    assert b["decision"] == "BLOCK"
    w.ids["block"] = b["entry_id"]
    if before_anchor:
        before_anchor(w)
    w.publish_anchor()
    return w


@pytest.fixture()
def world(tmp_path) -> World:
    w = build(tmp_path)
    yield w
    w.eng.storage.close()


def resign_from(db: str, start: int, crypto: Any) -> None:
    """Re-hash, re-link and re-sign rows from index `start` with `crypto`
    (a full history rewrite by someone holding a signing key)."""
    c = sqlite3.connect(db)
    c.row_factory = sqlite3.Row
    rows = c.execute("SELECT rowid, * FROM audit_log ORDER BY timestamp ASC, rowid ASC").fetchall()
    prev = rows[start - 1]["entry_hash"] if start else cg.GENESIS_HASH
    for r in rows[start:]:
        body = cg._audit_hash_body({
            "id": r["id"], "ts": r["timestamp"], "decision": r["decision"], "result": r["result"],
            "envelope": json.loads(r["intent_envelope"]), "prev_hash": prev,
            "engine_version": r["engine_version"], "environment_id": r["environment_id"],
            "metadata": r["metadata"], "policy_reasons": r["policy_reasons"]}, r["hash_schema"])
        h = hashlib.sha256(body).hexdigest()
        c.execute("UPDATE audit_log SET prev_hash=?, entry_hash=?, signature=? WHERE rowid=?",
                  (prev, h, base64.b64encode(crypto.sign(body)).decode(), r["rowid"]))
        prev = h
    c.commit()
    c.close()


def sql(db: str, stmt: str, args: tuple = ()) -> None:
    c = sqlite3.connect(db)
    c.execute(stmt, args)
    c.commit()
    c.close()
