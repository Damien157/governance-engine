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
signed head anchor (verify_chain) catches that on this box. If an off-box
anchor is configured on the governor (governor.offbox_anchor, see
haven_anchor.OffboxAnchorCheck), the gate then runs main's verify_with_sink
(plus the Rekor rollback reference and the high-water mark if given) BEFORE
replaying, and halts the governor (reason "anchor:...") if the off-box anchor
is ahead of or not on the local chain, an anchor or receipt fails, or the
high-water mark went backwards. An unreachable sink halts unless
on_unreachable="continue".

The off-box anchor is required: with none configured the governor halts
("anchor:required"). It is also checked, not just configured: the log head is
verified against the latest anchor at start-up and again before every approve
and begin_execution; and every revoke is followed by an anchor of the new head
(through the configured publisher), so a revocation is never left unanchored.
If that anchor cannot be written and verified, the governor halts and revoke
returns ok=False (the proposal stays revoked).

The deliberate opt-out is governor.allow_unanchored_haven = True (exactly
True, read from the instance's own __dict__); the gate then runs, records
anchor_status "unanchored_opt_in", and writes "unanchored_opt_in": true into
every signed Haven row (haven_gate, haven_lifecycle, haven_rules) so an
auditor can see it. The opt-out skips the re-checks and revoke anchoring.

Direct governor mutations: once attached, the governor's mutating methods
(approve, begin_execution, complete, revoke, rotate_rules) called on the
governor object itself are routed through the gate, so they are logged like
stack.haven.<step>. evaluate, replay_chain, replay_rule_manifests and
mark_rules_anchored called directly halt the governor
("direct_governor_mutation:<name>") and do nothing.

Rule manifests (rule-set history): every rule change is logged as a
result="haven_rules" row carrying the full manifest (version, hash, prev_hash
and the canonical rules snapshot). At start-up the gate hands those rows to
Governor.replay_rule_manifests(): the history must link back to genesis with
increasing versions and never loosen, every Rekor proof must verify offline,
and the RuleSet the governor was built with must be the last one or at least
as strict as it (then it is logged as a restart rotation). Otherwise the
governor halts. The first start on a chain logs the genesis manifest.
A manifest can be anchored in public Rekor (anchor_rule_manifest); the
receipt is verified offline (rekor_rule_proof_verifier) and logged as a
"proof" row. A manifest without a proof is allowed and reported as
unanchored (Governor.rules_anchored False).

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
import threading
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
        self._gate_calls = threading.local()
        self.offbox_anchor_status: Dict[str, Any] = {"status": "unchecked", "reasons": []}
        self._guard_governor(governor)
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
                "SELECT result, metadata FROM audit_log "
                "WHERE result IN ('haven_gate', 'haven_lifecycle', 'haven_rules') "
                "ORDER BY timestamp ASC, rowid ASC").fetchall()
            parsed = [(r[0], json.loads(r[1])) for r in rows]
            if not self._check_offbox_anchor(storage):
                return                                   # governor already halted
            if not self._anchor_pending_revokes(storage):
                return                                   # governor already halted
            self._orig("replay_chain")([m for res, m in parsed if res != "haven_rules"])
            new = self._orig("replay_rule_manifests")(
                                      [m for res, m in parsed if res == "haven_rules"])
            if new is None:
                return                                   # governor already halted
            for m in new:
                if not self._log_manifest(m, "genesis" if m.prev_hash is None else "restart_rotation"):
                    self.governor.halt("rules:rule_manifest_unlogged")
                    return
        except Exception:
            self.governor.halt("chain_replay_error")

    def _check_offbox_anchor(self, storage: Any) -> bool:
        """Compare the local chain with the newest off-box anchor before the
        replay. Returns False after halting the governor."""
        from .haven_anchor import check_offbox_anchor

        cfg = getattr(self.governor, "offbox_anchor", None)
        res = check_offbox_anchor(cfg, storage)
        self.offbox_anchor_status = res
        if res.get("status") == "halt":
            reasons = res.get("reasons") or ["anchor:check_error"]
            self.governor.halt(",".join(reasons)[:200])
            return False
        if res.get("status") == "unanchored":
            # No off-box anchor configured: fail closed. Without it, an audit DB
            # rolled back together with its local anchor (and the lifecycle
            # store) is not caught at start-up and a revoked id can come back.
            # The one way past this is a deliberate opt-out on the governor
            # instance: allow_unanchored_haven set to exactly True. It is read
            # from the instance's own __dict__, so a class attribute, an
            # inherited value or a truthy non-True value never counts.
            if vars(self.governor).get("allow_unanchored_haven") is True:
                self.offbox_anchor_status = {"status": "unanchored_opt_in", "reasons": []}
                return True
            self.offbox_anchor_status = {"status": "halt", "reasons": ["anchor:required"]}
            self.governor.halt("anchor:required")
            return False
        return True

    def _opted_out(self) -> bool:
        return self.offbox_anchor_status.get("status") == "unanchored_opt_in"

    def _fail_anchor(self, reason: str, cause: Optional[str] = None) -> str:
        """Halt the governor on an anchor failure and return the reason."""
        reason = reason[:200]
        self.offbox_anchor_status = {"status": "halt", "reasons": [reason],
                                     **({"cause": cause[:200]} if cause else {})}
        self.governor.halt(reason)
        return reason

    def _anchor_pending_revokes(self, storage: Any) -> bool:
        """At attach: a revoke the newest anchor does not cover is anchored now.

        A revoke is anchored right after it is logged (see revoke()). If that
        publish failed, the revoke row is in the chain but no anchor covers it,
        and a restart with a working sink would otherwise come up healthy: the
        log could then be rolled back to before the revoke and the revoked
        proposal would be APPROVED again. So if any successful revoke row comes
        after the newest anchor's row_count, publish a fresh anchor and verify
        that it covers the head; if that fails, halt with
        ``anchor:unanchored_revoke``. Returns False after halting. A
        deliberate opt-out skips it."""
        if self._opted_out():
            return True
        last_revoke = 0
        rows = storage.conn.execute(
            "SELECT result, metadata FROM audit_log ORDER BY timestamp ASC, rowid ASC")
        for idx, (result, meta) in enumerate(rows, start=1):
            if result != "haven_lifecycle":
                continue
            m = json.loads(meta)
            if m.get("haven_lifecycle") == "revoke" and m.get("ok") is True:
                last_revoke = idx
        if last_revoke == 0:
            return True
        covered = self.offbox_anchor_status.get("last_anchor_row_count")
        if isinstance(covered, int) and covered >= last_revoke:
            return True
        return self._anchor_head(fail_as="anchor:unanchored_revoke") is None

    def _verify_anchor_now(self, fail_as: Optional[str] = None) -> Optional[str]:
        """Check the log head against the latest off-box anchor, now.

        Used before every approval or execution start, which depend on the
        log's history (a rolled-back log would hide a revoke). Returns None if
        the log is consistent with the anchor, else halts the governor and
        returns the reason (``fail_as`` if given; the cause is kept in the
        status). A deliberate opt-out skips it."""
        if self._opted_out():
            return None
        from .haven_anchor import check_offbox_anchor

        def fail(reason: str) -> str:
            return self._fail_anchor(fail_as or reason, cause=reason if fail_as else None)

        try:
            res = check_offbox_anchor(getattr(self.governor, "offbox_anchor", None),
                                      self.stack.engine.storage)
        except Exception as exc:
            return fail(f"anchor:check_error:{type(exc).__name__}")
        status = res.get("status")
        if status in ("anchored", "anchor_unreachable"):
            self.offbox_anchor_status = res
            return None
        if status == "unanchored":
            return fail("anchor:required")
        return fail(",".join(res.get("reasons") or ["anchor:check_error"]))

    def _anchor_head(self, fail_as: Optional[str] = None) -> Optional[str]:
        """Anchor the current log head and verify the anchor covers it.

        Called after a revoke has been logged, so a revocation is never left
        unanchored (and at attach, for a revoke whose anchor write failed
        earlier). Returns None on success; on any failure halts the governor
        and returns the reason (``fail_as`` if given; the cause is kept in the
        status). A deliberate opt-out skips it."""
        if self._opted_out():
            return None

        def fail(reason: str) -> str:
            return self._fail_anchor(fail_as or reason, cause=reason if fail_as else None)

        publisher = getattr(getattr(self.governor, "offbox_anchor", None), "publisher", None)
        if publisher is None:
            return fail("anchor:revoke_unanchorable")
        try:
            rows = self.stack.engine.storage.conn.execute("SELECT COUNT(*) FROM audit_log").fetchone()[0]
            publisher.publish()
        except Exception as exc:
            return fail(f"anchor:revoke_unanchored:{type(exc).__name__}")
        err = self._verify_anchor_now(fail_as=fail_as)
        if err is not None:
            return err
        covered = self.offbox_anchor_status.get("last_anchor_row_count")
        if not isinstance(covered, int) or covered < rows:
            return fail("anchor:revoke_unanchored:head_not_covered")
        return None

    def _log_manifest(self, manifest: Any, why: str) -> bool:
        try:
            self._log(summary={"haven_rules": "manifest", "why": why, "manifest": manifest.to_json()},
                      decision=ALLOW, result="haven_rules",
                      reasons=[f"haven_rules:{why}"], risk=0.0)
            return True
        except Exception:
            return False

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
        if self.offbox_anchor_status.get("status") == "unanchored_opt_in":
            # Deliberate opt-out of the off-box anchor: say so in the signed row.
            summary = {**summary, "unanchored_opt_in": True}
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

    def _revoke_quietly(self, pid: Optional[str], why: str, *, halt_if_approved: bool = False) -> None:
        """Revoke without a lifecycle row or an anchor (the verdict row, or the
        failure to write one, is the record). ``halt_if_approved``: when the
        proposal was APPROVED or EXECUTING, this revoke has no row and no
        anchor, so the governor is halted (fail closed) rather than leaving a
        quiet revoke that a rollback could undo."""
        try:
            state = self.governor.state(pid) if pid else None
            if state not in (None, *self._hc.TERMINAL):
                self._orig("revoke")(pid, why)
                if halt_if_approved and state in (self._hc.APPROVED, self._hc.EXECUTING):
                    self._orig("halt")(why)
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
            v = self._orig("evaluate")(h.get("credential"), proposal)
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
                "anchor_status": self.offbox_anchor_status.get("status"),
            }
            reasons = list(out.get("reasons") or [])
            audit_entry_id: Optional[str] = None
            try:
                audit_entry_id = self._log(summary=summary, decision=final, result="haven_gate",
                                           reasons=list(v.reasons), risk=v.signals.get("risk", 1.0))
            except Exception as exc:
                final = BLOCK
                self._revoke_quietly(pid, "haven_audit_write_failed", halt_if_approved=True)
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
                "anchor_status": self.offbox_anchor_status.get("status"),
                **({"audit_error": summary["audit_error"]} if "audit_error" in summary else {}),
            }
            return out
        except Exception as exc:
            self._revoke_quietly(pid, "haven_gate_error", halt_if_approved=True)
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
                self._revoke_quietly(pid if isinstance(pid, str) else None, f"haven_audit_write_failed:{op}",
                                     halt_if_approved=True)
                result.update(ok=False, state=self.governor.state(pid) if isinstance(pid, str) else None,
                              reason="haven_audit_write_failed")
        return result

    def _refused_by_anchor(self, proposal_id: Any) -> Optional[Dict[str, Any]]:
        err = self._verify_anchor_now()
        if err is None:
            return None
        state = self.governor.state(proposal_id) if isinstance(proposal_id, str) else None
        return {"ok": False, "state": state, "reason": err}

    def approve(self, proposal_id: Any, approver_credential: Any) -> Dict[str, Any]:
        refused = self._refused_by_anchor(proposal_id)
        if refused is not None:
            return refused
        return self._step("approve", proposal_id,
                          lambda: self._orig("approve")(proposal_id, approver_credential), must_log=True)

    def begin_execution(self, proposal_id: Any, credential: Any, content: Any) -> Dict[str, Any]:
        refused = self._refused_by_anchor(proposal_id)
        if refused is not None:
            return refused
        return self._step("begin_execution", proposal_id,
                          lambda: self._orig("begin_execution")(proposal_id, credential, content),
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
                          lambda: self._orig("complete")(proposal_id, credential), must_log=False)

    def rotate_rules(self, new_rules: Any) -> Dict[str, Any]:
        """Tighten-only rule rotation, recorded in the signed chain with the old
        and new rule-set hashes. A looser set is refused (and logged)."""
        try:
            old = self.governor.rules
            prev = {"previous_ruleset_hash": old.hash, "previous_ruleset_version": old.version}
        except Exception:
            prev = {}
        try:
            before = self.governor.rule_manifest.hash
        except Exception:
            before = None
        result = self._step("rotate_rules", None, lambda: self._orig("rotate_rules")(new_rules),
                            must_log=False, extra=prev)
        try:
            m = self.governor.rule_manifest
            if result.get("ok") and m.hash != before and not self._log_manifest(m, "rotate_rules"):
                raise RuntimeError("manifest not logged")
        except Exception:
            # A rule change without its manifest in the chain does not stand.
            self.governor.halt("rules:rule_manifest_unlogged")
            result.update(ok=False, reason="rule_manifest_unlogged")
        return result

    def attach_rule_manifest_proof(self, manifest_hash: Any, receipt: Any) -> Dict[str, Any]:
        """Verify a Rekor receipt for a manifest offline and log it as a proof
        row. A receipt that does not verify is refused and not logged."""
        try:
            if not self.governor.verify_rule_proof(manifest_hash, receipt):
                return {"ok": False, "reason": "proof_invalid"}
            entry_id = self._log(summary={"haven_rules": "proof", "hash": manifest_hash, "receipt": receipt},
                                 decision=ALLOW, result="haven_rules",
                                 reasons=["haven_rules:proof"], risk=0.0)
            self._orig("mark_rules_anchored")(manifest_hash, receipt)
            return {"ok": True, "audit_entry_id": entry_id,
                    "rules_anchored": self.governor.rules_anchored}
        except Exception as exc:
            return {"ok": False, "reason": "internal.error", "error": type(exc).__name__}

    def anchor_rule_manifest(self, signer: Any, client: Any) -> Dict[str, Any]:
        """Anchor the current manifest hash in Rekor (digest only: a
        hashedrekord over the 32-byte hash, signed by ``signer``, an anchor
        key), then attach the receipt. ``client`` is a rekor_anchor.RekorClient."""
        try:
            from .rekor_anchor import build_hashedrekord
            h = self.governor.rule_manifest.hash
            receipt = client.submit(build_hashedrekord(h, signer))
        except Exception as exc:
            return {"ok": False, "reason": "rekor_error", "error": type(exc).__name__}
        out = self.attach_rule_manifest_proof(h, receipt)
        out["receipt"] = receipt
        return out

    def revoke(self, proposal_id: Any, reason: str = "") -> Dict[str, Any]:
        """Revoke, log the row, then anchor the log head, so a revocation is
        never left unanchored. If the row cannot be logged or the anchor cannot
        be written and verified, the governor is halted (every verdict BLOCK)
        and the call returns ok=False; the proposal stays revoked, since a
        revoke only ever tightens."""
        out = self._step("revoke", proposal_id,
                         lambda: self._orig("revoke")(proposal_id, reason), must_log=False)
        if out.get("ok") is True:
            err = (self._fail_anchor("anchor:revoke_unlogged") if "audit_error" in out
                   else self._anchor_head())
            if err is not None:
                out.update(ok=False, reason=err, revoked_unanchored=True)
        return out

    # -- direct governor mutations ------------------------------------------

    # Routed through the gate (logged): lifecycle steps and rule rotation.
    _ROUTED = ("approve", "begin_execution", "complete", "revoke", "rotate_rules")
    # Refused and halts the governor: proposals, replays and anchoring flags.
    _REFUSED = ("evaluate", "replay_chain", "replay_rule_manifests", "mark_rules_anchored")

    def _orig(self, name: str):
        """The governor's own (unwrapped) method."""
        orig = self._governor_originals.get(name)
        return orig if orig is not None else getattr(self.governor, name)

    def _guard_governor(self, governor: Any) -> None:
        self._governor_originals: Dict[str, Any] = {}
        if not isinstance(governor, self._hc.Governor):
            return
        for name in self._ROUTED + self._REFUSED:
            orig = getattr(governor, name, None)
            if orig is None or getattr(orig, "__haven_gate_guard__", False):
                continue
            # A later attach finds the class guard installed by an earlier one;
            # the original is the unwrapped method, bound to this governor.
            cls_fn = getattr(type(governor), name, None)
            if cls_fn is not None and getattr(cls_fn, "__haven_gate_class_guard__", False) \
                    and getattr(orig, "__func__", None) is cls_fn:
                orig = getattr(cls_fn, "__haven_gate_orig__").__get__(governor, type(governor))
            self._governor_originals[name] = orig
            setattr(governor, name, self._make_guard(name, orig, name in self._ROUTED))
        self._guard_unbound_calls(governor)

    def _guard_unbound_calls(self, governor: Any) -> None:
        """Catch unbound calls such as ``Governor.revoke(gov, ...)``.

        Instance attributes only intercept ``gov.revoke(...)``. An unbound call
        looks the method up on the class named by the caller, so the guard goes
        on the class attribute of every class in the governor's MRO that defines
        the method. Each attached governor records its gate in
        ``_haven_gate_owner``; a governor that was never attached (no owner)
        keeps the original behaviour."""
        object.__setattr__(governor, "_haven_gate_owner", self)
        for klass in type(governor).__mro__:
            for name in self._ROUTED + self._REFUSED:
                fn = klass.__dict__.get(name)
                if fn is None or getattr(fn, "__haven_gate_class_guard__", False):
                    continue
                setattr(klass, name, _class_guard(name, fn, name in self._ROUTED))

    def _dispatch_unbound(self, name: str, orig: Any, routed: bool,
                          gov_self: Any, args: tuple, kwargs: dict) -> Any:
        inst = gov_self.__dict__.get(name)
        if getattr(inst, "__haven_gate_guard__", False):
            # the instance guard is still installed: same path as gov.<name>()
            return inst(*args, **kwargs)
        # the instance guard was removed: refuse and halt
        self._orig("halt")(f"direct_governor_mutation_unbound:{name}")
        if routed:
            return self._hc.StepResult(False, None, "internal.error")
        if name == "evaluate":
            return orig(gov_self, *args, **kwargs)      # halted: BLOCK internal.error
        return False if name == "replay_chain" else None

    def _make_guard(self, name: str, orig: Any, routed: bool):
        gate = self

        def guarded(*args: Any, **kwargs: Any):
            if getattr(gate._gate_calls, "inside", False):
                return orig(*args, **kwargs)
            if routed:
                return gate._route_direct(name, orig, *args, **kwargs)
            gate._orig("halt")(f"direct_governor_mutation:{name}")
            if name == "evaluate":
                return orig(*args, **kwargs)      # halted: BLOCK internal.error
            if name == "replay_chain":
                return False
            return None

        guarded.__haven_gate_guard__ = True  # type: ignore[attr-defined]
        return guarded

    def _route_direct(self, name: str, orig: Any, *args: Any, **kwargs: Any) -> Any:
        """A direct governor.<step>() goes through the gate's logged step."""
        self._gate_calls.inside = True
        try:
            out = getattr(HavenGate, name)(self, *args, **kwargs)
        except Exception:
            self._orig("halt")(f"direct_governor_mutation_unlogged:{name}")
            return self._hc.StepResult(False, None, "internal.error")
        finally:
            self._gate_calls.inside = False
        if not isinstance(out, Mapping):
            self._orig("halt")(f"direct_governor_mutation_unlogged:{name}")
            return self._hc.StepResult(False, None, "internal.error")
        return self._hc.StepResult(out.get("ok") is True, out.get("state"), str(out.get("reason")))


def rekor_rule_proof_verifier(anchor_public_pem: bytes, rekor_public_pem: Optional[bytes] = None):
    """A Governor(rule_proof_verifier=...) that checks a Rekor receipt offline
    with main's verify_receipt: entry digest == manifest hash, signed by the
    pinned anchor key, Merkle inclusion, signed checkpoint and SET, against the
    pinned Rekor key (config/rekor/rekor.sigstore.dev.pub by default)."""
    from .anchor_key import AnchorPublicKey
    from .rekor_anchor import load_pinned_rekor_key, verify_receipt

    akey = AnchorPublicKey(anchor_public_pem)
    rpem = rekor_public_pem if rekor_public_pem is not None else load_pinned_rekor_key()

    def verify(manifest_hash: str, receipt: Any) -> bool:
        try:
            reasons, digest = verify_receipt(receipt, anchor_key=akey, rekor_public_pem=rpem,
                                             expected_digest=manifest_hash)
            return reasons == [] and digest == manifest_hash
        except Exception:
            return False

    return verify


def _class_guard(name: str, orig: Any, routed: bool):
    """Wrap a Governor class method so unbound calls on an attached governor
    go through its gate (see HavenGate._guard_unbound_calls)."""
    import functools

    @functools.wraps(orig)
    def guarded(gov_self: Any, *args: Any, **kwargs: Any):
        gate = gov_self.__dict__.get("_haven_gate_owner")
        if not isinstance(gate, HavenGate) or getattr(gate._gate_calls, "inside", False):
            return orig(gov_self, *args, **kwargs)
        return gate._dispatch_unbound(name, orig, routed, gov_self, args, kwargs)

    guarded.__haven_gate_class_guard__ = True  # type: ignore[attr-defined]
    guarded.__haven_gate_orig__ = orig  # type: ignore[attr-defined]
    return guarded
