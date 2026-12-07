"""Haven gate: runs a haven_core.Governor after GovernedStack's own decision.

Tighten-only. The final decision is the strictest of the stack's decision and
Haven's verdict, so Haven can never turn a stack BLOCK or REVIEW into ALLOW.

Every verdict is written to the stack's signed, hash-chained audit log as a
linked row (result="haven_gate") carrying the rule-set version and hash, the
rules that fired, their regulatory references and the content hash. Lifecycle
steps (approve, begin_execution, complete, revoke) are logged the same way
(result="haven_lifecycle").

Fail closed:
* missing or bad Haven inputs (credential, domain) give a Haven BLOCK;
* an exception anywhere in the gate gives BLOCK (reason haven_gate_error);
* if the audit row cannot be written, the decision becomes BLOCK and the
  proposal is revoked, so nothing executes without a record;
* if the stack itself did not ALLOW, the Haven proposal is revoked, so it
  cannot be executed through Haven's lifecycle alone.

Start-up replay (rollback / lost-revoke protection): every Haven row carries
the lifecycle store's id and generation. When the gate is attached, it runs
the stack's verify_chain(); if the chain does not verify, the governor is
halted. Otherwise it hands every Haven row to Governor.replay_chain(), so any
id the chain shows revoked or used stays revoked whatever the store says, and
a durable store that is behind the chain (rolled back) or is not the store the
chain last used (replaced) halts the governor. One lifecycle store per audit
chain. This relies on the audit chain itself not being rolled back: the local
signed head anchor (verify_chain) catches that on this box; the off-box
AnchorPublisher / verify_with_sink check is not run here.

Usage:
    gov = haven_core.Governor(rules, identities, assessor)
    stack = GovernedStack(config=..., haven_governor=gov)
    env = await stack.govern(intent, token, haven={
        "credential": agent_credential, "domain": "finance", "proposal_id": "p-17"})
    env["haven"]["proposal_id"], env["haven"]["ruleset_hash"], ...
    stack.haven.begin_execution("p-17", agent_credential, HavenGate.content_for(intent))
"""
from __future__ import annotations

import json
import uuid
from typing import Any, Dict, Mapping, Optional

from .decision_norm import ALLOW, BLOCK, canonical_decision, tighten

ENGINE_VERSION_PREFIX = "haven-core"


class HavenGate:
    def __init__(self, governor: Any, stack: Any) -> None:
        import haven_core  # imported only when a Haven governor is configured

        if not isinstance(governor, haven_core.Governor):
            raise ValueError("haven_governor must be a haven_core.Governor")
        self._hc = haven_core
        self.governor = governor
        self.stack = stack
        self.engine_version = f"{ENGINE_VERSION_PREFIX} {haven_core.__version__}"
        self._replay_from_chain()

    def _replay_from_chain(self) -> None:
        """Re-apply revocations and used ids from the verified signed chain.
        Never raises; any failure halts the governor (fail closed)."""
        try:
            storage = self.stack.engine.storage
            vc = storage.verify_chain()
            if not (isinstance(vc, Mapping) and vc.get("valid") is True
                    and not vc.get("broken_entries")):
                self.governor.halt("audit_chain_invalid")
                return
            rows = storage.conn.execute(
                "SELECT metadata FROM audit_log WHERE result IN ('haven_gate', 'haven_lifecycle') "
                "ORDER BY timestamp ASC, rowid ASC").fetchall()
            summaries = [json.loads(r[0]) for r in rows]
            self.governor.replay_chain(summaries)
        except Exception:
            self.governor.halt("chain_replay_error")

    # -- helpers -----------------------------------------------------------

    @staticmethod
    def content_for(intent: Any) -> Dict[str, Any]:
        """The exact content Haven binds an approval to: action + payload."""
        if not isinstance(intent, Mapping):
            return {"action": None, "payload": None}
        payload = intent.get("payload")
        return {"action": intent.get("action"),
                "payload": dict(payload) if isinstance(payload, Mapping) else payload}

    def _log(self, *, summary: Dict[str, Any], decision: str, result: str,
             reasons: list, risk: float) -> str:
        storage = self.stack.engine.storage
        return storage.log_decision(
            intent=summary,
            decision=decision,
            result=result,
            verification_score=1.0 if decision == ALLOW else 0.3,
            risk_signal=float(risk),
            anomaly_signal=0.0,
            policy_reasons=list(reasons),
            metadata=summary,
            engine_version=self.engine_version,
            enqueue_review=False,
        )

    def _revoke_quietly(self, pid: Optional[str], why: str) -> None:
        try:
            if pid and self.governor.state(pid) not in (None, *self._hc.TERMINAL):
                self.governor.revoke(pid, why)
        except Exception:
            pass

    # -- decision ------------------------------------------------------------

    def apply(self, envelope: Dict[str, Any], intent: Any, hopts: Any) -> Dict[str, Any]:
        """Return a copy of envelope tightened by Haven. Never raises."""
        pid: Optional[str] = None
        try:
            out = dict(envelope)
            stack_decision = canonical_decision(out.get("decision"))
            h = hopts if isinstance(hopts, Mapping) else {}
            pid_in = h.get("proposal_id")
            pid = pid_in if isinstance(pid_in, str) and pid_in.strip() else f"stack-{uuid.uuid4()}"
            action = intent.get("action") if isinstance(intent, Mapping) else None
            proposal = self._hc.Proposal(pid, h.get("domain"), action, self.content_for(intent))
            v = self.governor.evaluate(h.get("credential"), proposal)
            pid = v.proposal_id or pid.strip().lower()
            final = tighten(stack_decision, v.decision)

            if stack_decision != ALLOW:
                self._revoke_quietly(pid, f"stack_decision:{stack_decision}")

            summary = {
                "haven_for": out.get("entry_id"),
                "proposal_id": pid,
                "domain": v.domain,
                "action": action,
                "subject": v.subject,
                "content_hash": v.signals.get("content_hash"),
                "ruleset_version": v.ruleset_version,
                "ruleset_hash": v.ruleset_hash,
                "refs_status": v.refs_status,
                "haven_decision": v.decision,
                "haven_reasons": list(v.reasons),
                "regulatory_refs": list(v.regulatory_refs),
                "stack_decision": stack_decision,
                "final_decision": final,
                "lifecycle_state": self.governor.state(pid),
                "store_id": self.governor.store_id,
                "store_generation": self.governor.store_generation,
            }
            reasons = list(out.get("reasons") or [])
            audit_entry_id: Optional[str] = None
            try:
                audit_entry_id = self._log(summary=summary, decision=final, result="haven_gate",
                                           reasons=list(v.reasons), risk=v.signals.get("risk", 1.0))
            except Exception as exc:
                final = BLOCK
                self._revoke_quietly(pid, "haven_audit_write_failed")
                reasons.append("haven_audit_write_failed")
                summary["audit_error"] = type(exc).__name__

            if v.decision != ALLOW:
                reasons.extend(f"haven:{r}" for r in v.reasons if f"haven:{r}" not in reasons)
            out["decision"] = final
            out["reasons"] = reasons
            out["haven"] = {
                "proposal_id": pid,
                "decision": v.decision,
                "reasons": list(v.reasons),
                "regulatory_refs": list(v.regulatory_refs),
                "refs_status": v.refs_status,
                "ruleset_version": v.ruleset_version,
                "ruleset_hash": v.ruleset_hash,
                "lifecycle_state": self.governor.state(pid),
                "audit_entry_id": audit_entry_id,
                **({"audit_error": summary["audit_error"]} if "audit_error" in summary else {}),
            }
            return out
        except Exception as exc:
            self._revoke_quietly(pid, "haven_gate_error")
            out = dict(envelope) if isinstance(envelope, Mapping) else {}
            out["decision"] = BLOCK
            out["reasons"] = list(out.get("reasons") or []) + ["haven_gate_error"]
            out["haven"] = {"proposal_id": pid, "decision": BLOCK, "error": type(exc).__name__}
            return out

    # -- lifecycle (each step logged to the signed chain) -------------------

    def _step(self, op: str, pid: Any, call, *, must_log: bool,
              extra: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        try:
            r = call()
        except Exception as exc:
            return {"ok": False, "state": None, "reason": "internal.error", "error": type(exc).__name__}
        result = {"ok": bool(r.ok), "state": r.state, "reason": r.reason}
        summary = {"haven_lifecycle": op, "proposal_id": pid if isinstance(pid, str) else None,
                   "ok": result["ok"], "state": r.state, "reason": r.reason,
                   "ruleset_hash": self.governor.rules.hash,
                   "ruleset_version": self.governor.rules.version,
                   "store_id": self.governor.store_id,
                   "store_generation": self.governor.store_generation,
                   **(extra or {})}
        try:
            result["audit_entry_id"] = self._log(
                summary=summary, decision=ALLOW if r.ok else BLOCK, result="haven_lifecycle",
                reasons=[f"haven_lifecycle:{op}", r.reason], risk=0.0 if r.ok else 1.0)
        except Exception as exc:
            result["audit_error"] = type(exc).__name__
            if must_log and r.ok:
                # A state change with no record does not stand: revoke and refuse.
                self._revoke_quietly(pid if isinstance(pid, str) else None, f"haven_audit_write_failed:{op}")
                result.update(ok=False, state=self.governor.state(pid) if isinstance(pid, str) else None,
                              reason="haven_audit_write_failed")
        return result

    def approve(self, proposal_id: Any, approver_credential: Any) -> Dict[str, Any]:
        return self._step("approve", proposal_id,
                          lambda: self.governor.approve(proposal_id, approver_credential), must_log=True)

    def begin_execution(self, proposal_id: Any, credential: Any, content: Any) -> Dict[str, Any]:
        return self._step("begin_execution", proposal_id,
                          lambda: self.governor.begin_execution(proposal_id, credential, content),
                          must_log=True)

    def checkpoint(self, proposal_id: Any) -> Dict[str, Any]:
        """Read-only; not logged (called before every side effect)."""
        try:
            r = self.governor.checkpoint(proposal_id)
            return {"ok": bool(r.ok), "state": r.state, "reason": r.reason}
        except Exception as exc:
            return {"ok": False, "state": None, "reason": "internal.error", "error": type(exc).__name__}

    def complete(self, proposal_id: Any, credential: Any) -> Dict[str, Any]:
        return self._step("complete", proposal_id,
                          lambda: self.governor.complete(proposal_id, credential), must_log=False)

    def rotate_rules(self, new_rules: Any) -> Dict[str, Any]:
        """Tighten-only rule rotation, recorded in the signed chain with the old
        and new rule-set hashes. A looser set is refused (and logged)."""
        try:
            old = self.governor.rules
            prev = {"previous_ruleset_hash": old.hash, "previous_ruleset_version": old.version}
        except Exception:
            prev = {}
        return self._step("rotate_rules", None, lambda: self.governor.rotate_rules(new_rules),
                          must_log=False, extra=prev)

    def revoke(self, proposal_id: Any, reason: str = "") -> Dict[str, Any]:
        return self._step("revoke", proposal_id,
                          lambda: self.governor.revoke(proposal_id, reason), must_log=False)
