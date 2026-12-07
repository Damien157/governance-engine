"""
GovernedStack — compose existing packages into one governed request pipeline.

Does not rewrite HAIS / Haven2 / imprint / CLF-CBF-QP internals; only wires them.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import sys
import threading
import time
from pathlib import Path
from typing import Any, Dict, Optional

_fcntl: Any
try:  # POSIX: cross-process lock for the audit fallback file
    import fcntl as _fcntl
except ImportError:  # pragma: no cover - non-POSIX: thread lock only
    _fcntl = None

# ---------------------------------------------------------------------------
# Import path bootstrap (repo layout is multi-root)
# ---------------------------------------------------------------------------

_REPO_ROOT = Path(__file__).resolve().parents[2]


def ensure_import_paths() -> Path:
    """Put src/, repo root, hais/, imprint/src, haven2/src on sys.path once.

    Repo root precedes hais/ so certified_governance_unified.py (v1.1) wins
    over the hais/ re-export stub. Also enables sketch imports: diagnostics/,
    solvers/, fluids/, haven/.
    """
    roots = [
        _REPO_ROOT / "src",
        _REPO_ROOT,  # unified module + diagnostics/solvers/fluids/haven
        _REPO_ROOT / "hais",
        _REPO_ROOT / "imprint" / "src",
        _REPO_ROOT / "haven2" / "src",
    ]
    # Insert reversed so the first entry in roots ends up at sys.path[0].
    for p in reversed(roots):
        s = str(p)
        if s not in sys.path:
            sys.path.insert(0, s)
    # If both root and hais are present, keep root ahead of hais (unified wins).
    root_s = str(_REPO_ROOT)
    hais_s = str(_REPO_ROOT / "hais")
    if root_s in sys.path and hais_s in sys.path:
        if sys.path.index(root_s) > sys.path.index(hais_s):
            sys.path.remove(root_s)
            sys.path.insert(sys.path.index(hais_s), root_s)
    return _REPO_ROOT


ensure_import_paths()


# Sole ops source of truth is certified_governance_unified v1.1.
# Legacy split modules (hais/certified_governance.py, zk_enhanced_governance.py)
# remain on disk but are not imported here.
from certified_governance_unified import (  # noqa: E402
    ZKEnhancedGovernanceEngine as _OpsEngine,
)
from hais_unified_kernel import SovereignKernel  # noqa: E402
from haven2 import Haven2Engine  # noqa: E402
from pydantic import BaseModel  # noqa: E402

from .error_digest import error_digest as _keyed_error_digest  # noqa: E402
from .error_digest import require_key_at_startup as _require_digest_key  # noqa: E402
from .error_digest import short_tag as _digest_tag  # noqa: E402

_OPS_ERR_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.:\-]{0,79}$")
from .contracts import (  # noqa: E402
    IntentValidationError,
    intent_invalid_envelope,
    intent_to_govern_dict,
    map_error_code,
)
from .credential_guard import assert_agent_environment  # noqa: E402
from .decision_norm import denial as _denial  # noqa: E402
from .observability import (  # noqa: E402
    DecisionMetrics,
    decision_label_from_envelope,
    structured_log,
)


class GovernedStack:
    """
    Unified entry point:

      Ops (CGE/ZK) → HAIS SovereignKernel → Haven2 energy/latch
        → optional imprint 3DM / CLF-CBF-QP solvers when ALLOW.
    """

    CAP_THROTTLE = 0.25

    def __init__(
        self,
        config: Optional[Dict[str, Any]] = None,
        crypto: Any = None,
        anchor_write_guard: Any = None,
        collapse_monitor: Any = None,
        topology_monitor: Any = None,
    ) -> None:
        # Tripwire (not a seal): refuse to build if raw provider tokens are
        # visible; they belong only in the sidecar (HAVEN_PROCESS_ROLE=sidecar).
        assert_agent_environment()
        ensure_import_paths()
        # Optional audit_anchor.AnchorWriteGuard: tighten-only BLOCK once too
        # many audit rows are unanchored or the anchor store is unreadable.
        self.anchor_write_guard = anchor_write_guard
        # Optional meta layers (docs/META_LAYERS.md): collapse.CollapseMonitor
        # and gov_topology.TopologyMonitor. Opt-in; tighten-only floors.
        self.collapse_monitor = collapse_monitor
        self.topology_monitor = topology_monitor
        cfg = dict(_OpsEngine._default_config())
        if config:
            cfg.update(config)
        # Fail at start-up (before any audit write) if a digest key is
        # required here but missing/unusable (GOVERNANCE_ERROR_DIGEST_REQUIRED=1
        # or config["error_digest_required"]).
        _require_digest_key(required=True if cfg.get("error_digest_required") else None)
        self.config = cfg
        self.engine = _OpsEngine(cfg, crypto=crypto)
        self.kernel = SovereignKernel()  # sigmoid m=0.5, cap=exp(-2.2*S*τ)
        self.haven2 = Haven2Engine()
        self._qp = None
        self._plant = None
        self._imprint_ready = False
        self.metrics = DecisionMetrics()
        # Last-resort sink for a final-decision audit write that could not
        # reach the hash chain at all (see _record_final_write_failure).
        # Process-wide thread lock; cross-process safety is an flock on the
        # file itself (see _append_fallback_record).
        self._fallback_lock = GovernedStack._FALLBACK_THREAD_LOCK

    # ------------------------------------------------------------------
    # Lazy solvers
    # ------------------------------------------------------------------

    def _ensure_qp(self):
        if self._qp is not None:
            return self._qp
        import numpy as np

        from governance_engine import (
            CLFCBFQPController,
            ControlBarrierFunction,
            ControlLyapunovFunction,
            Plant,
        )

        plant = Plant()
        clf = ControlLyapunovFunction(plant, x_c=np.array([0.5, 0.0]))
        cbf = ControlBarrierFunction(plant, p_max=1.0, k_cbf=2.0)
        self._plant = plant
        self._qp = CLFCBFQPController(clf, cbf)
        return self._qp

    def _ensure_imprint(self):
        if self._imprint_ready:
            return
        # Touch imports so failures surface once, lazily.
        import imprint  # noqa: F401

        self._imprint_ready = True

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def issue_token(self, user: str, role: str = "user") -> str:
        """Issue a JWT for demos / tests via the underlying SecurityLayer."""
        return self.engine.security.generate_token(user, role)

    async def govern(self, intent: dict, token: str, **opts) -> dict:
        """
        Run the composed pipeline. Always returns a unified envelope:

          {decision, reasons, entry_id, hais{...}, haven2{...}, solver?, audit?,
           notes?, error_code?, latency_ms?}

        Intent contracts (pydantic): BaseModel intents are dumped; plain dicts
        are validated via GovernIntent / channel models. Validation failures
        return BLOCK + error_code=GOV_INTENT_INVALID (do not raise) so the
        gate stays consistent with other non-ALLOW outcomes.
        """
        t0 = time.perf_counter()
        action_hint = None
        try:
            if isinstance(intent, BaseModel):
                action_hint = getattr(intent, "action", None)
                intent = intent_to_govern_dict(intent)
            elif isinstance(intent, dict):
                action_hint = intent.get("action")
                try:
                    intent = intent_to_govern_dict(intent)
                except IntentValidationError as exc:
                    latency_ms = (time.perf_counter() - t0) * 1000.0
                    envelope = intent_invalid_envelope(
                        errors=exc.errors, message=str(exc)
                    )
                    envelope["latency_ms"] = round(latency_ms, 3)
                    self.metrics.record("BLOCK", latency_ms)
                    structured_log(
                        "govern_decision",
                        decision="BLOCK",
                        latency_ms=round(latency_ms, 3),
                        entry_id=None,
                        action=action_hint,
                        reasons=envelope.get("reasons"),
                        error_code=envelope.get("error_code"),
                    )
                    return envelope
            else:
                latency_ms = (time.perf_counter() - t0) * 1000.0
                envelope = intent_invalid_envelope(
                    errors=[{"msg": f"unsupported intent type: {type(intent).__name__}"}],
                    message=f"unsupported intent type: {type(intent).__name__}",
                )
                envelope["latency_ms"] = round(latency_ms, 3)
                self.metrics.record("BLOCK", latency_ms)
                structured_log(
                    "govern_decision",
                    decision="BLOCK",
                    latency_ms=round(latency_ms, 3),
                    entry_id=None,
                    action=None,
                    reasons=envelope.get("reasons"),
                    error_code=envelope.get("error_code"),
                )
                return envelope

            _payload = intent.get("payload") if isinstance(intent, dict) else None
            if _payload is not None and not isinstance(_payload, dict):
                # Fail closed: a non-dict payload is never scanned field-by-field
                # downstream; BLOCK instead of crashing or allowing.
                raise IntentValidationError(
                    f"payload must be an object, got {type(_payload).__name__}",
                    errors=[{"type": "dict_type", "loc": ["payload"],
                             "msg": "payload must be an object"}],
                )
            envelope = await self._govern_inner(intent, token, **opts)
        except IntentValidationError as exc:
            latency_ms = (time.perf_counter() - t0) * 1000.0
            envelope = intent_invalid_envelope(errors=exc.errors, message=str(exc))
            envelope["latency_ms"] = round(latency_ms, 3)
            self.metrics.record("BLOCK", latency_ms)
            structured_log(
                "govern_decision",
                decision="BLOCK",
                latency_ms=round(latency_ms, 3),
                entry_id=None,
                action=action_hint,
                reasons=envelope.get("reasons"),
                error_code=envelope.get("error_code"),
            )
            return envelope
        except Exception as exc:
            latency_ms = (time.perf_counter() - t0) * 1000.0
            self.metrics.record("ERROR", latency_ms)
            structured_log(
                "govern_error",
                decision="ERROR",
                latency_ms=round(latency_ms, 3),
                error=_keyed_error_digest(exc),
                action=(intent or {}).get("action") if isinstance(intent, dict) else action_hint,
            )
            raise
        latency_ms = (time.perf_counter() - t0) * 1000.0
        label = decision_label_from_envelope(envelope)
        code = map_error_code(
            decision=label,
            reasons=envelope.get("reasons"),
            notes=envelope.get("notes"),
        )
        if code and "error_code" not in envelope:
            envelope["error_code"] = code
        envelope["latency_ms"] = round(latency_ms, 3)
        self.metrics.record(label, latency_ms)
        structured_log(
            "govern_decision",
            decision=label,
            latency_ms=round(latency_ms, 3),
            entry_id=envelope.get("entry_id"),
            action=(intent or {}).get("action") if isinstance(intent, dict) else action_hint,
            reasons=envelope.get("reasons"),
            error_code=envelope.get("error_code"),
        )
        return envelope

    async def _govern_inner(self, intent: dict, token: str, **opts) -> dict:
        """Inner live pipeline (metrics recorded by govern())."""
        generate_proofs = bool(opts.get("generate_proofs", False))
        proof_mode = opts.get("proof_mode", "background")

        # ---- a) Ops layer -------------------------------------------------
        ops_kwargs: Dict[str, Any] = {}
        if type(self.engine).__name__ == "ZKEnhancedGovernanceEngine":
            ops_kwargs["generate_proofs"] = generate_proofs
            ops_kwargs["proof_mode"] = proof_mode
        # Human REVIEW voucher (from resolve_review) — exact-intent ALLOW short-circuit.
        if opts.get("approval_voucher"):
            ops_kwargs["approval_voucher"] = opts["approval_voucher"]

        ops = await self.engine.execute_governed_action(intent, token, **ops_kwargs)

        if ops.get("status") == "error":
            # The engine reports only an exception class name here; anything
            # that does not look like one is replaced, never echoed.
            raw_err = ops.get("error", "unknown")
            ops_err = raw_err if isinstance(raw_err, str) and _OPS_ERR_RE.match(raw_err) else "unrecognised"
            reasons = [f"ops_error:{ops_err}"]
            ops = {k: v for k, v in ops.items() if k != "error"}
            ops["error"] = ops_err
            code = map_error_code(decision="BLOCK", reasons=reasons)
            return self._envelope(
                decision="BLOCK",
                reasons=reasons,
                entry_id=None,
                hais=self._empty_hais(),
                haven2=self._haven2_snapshot(None),
                audit={"ops": ops},
                notes=["ops layer returned status=error; solvers skipped"],
                error_code=code,
            )

        result = ops.get("result") or {}
        decision = result.get("decision", "BLOCK")
        reasons = list(result.get("policy_reasons") or [])
        entry_id = result.get("entry_id")
        risk_signal = float(result.get("risk_signal") or 0.0)
        notes: list[str] = []

        # Telemetry for HAIS: prefer intent-provided, else map from ops signals.
        telemetry = dict(intent.get("telemetry") or {})
        analytics = ops.get("analytics") or {}
        anomaly_payload = analytics.get("anomaly_signal") or {}
        telemetry.setdefault("stress", float(intent.get("stress", risk_signal)))
        telemetry.setdefault(
            "anomaly",
            float(anomaly_payload.get("anomaly_signal", risk_signal)),
        )
        telemetry.setdefault("drift", float(intent.get("drift", 0.0)))

        difficulty = intent.get("difficulty")
        if difficulty is None:
            _p = intent.get("payload")
            difficulty = _p.get("difficulty", 0.5) if isinstance(_p, dict) else 0.5
        x = float(difficulty)

        # ---- b) HAIS sovereign kernel ------------------------------------
        hais_metrics = self.kernel.evaluate_state(x, telemetry)
        cap = float(hais_metrics["capability_cap"])
        if cap < self.CAP_THROTTLE:
            if decision == "ALLOW":
                notes.append(
                    "hais_capability_cap override: CGE logged ALLOW; "
                    "stack overrides decision to BLOCK; final decision appended as a linked audit entry"
                )
            decision = "BLOCK"
            if "hais_capability_cap" not in reasons:
                reasons.append("hais_capability_cap")

        # Haven2 always runs for envelope completeness; solvers gated below.

        # ---- c) Haven2 energy + transistor --------------------------------
        c_t = float(risk_signal if risk_signal else hais_metrics["risk_metric"])
        _v_raw = intent.get("v_t", telemetry.get("anomaly", 0.02))
        v_t = float(_v_raw if _v_raw is not None else 0.02)
        step = self.haven2.step(c_t=c_t, v_t=v_t)
        transistor_open = bool(step.open)
        haven2_info = {
            "realm": step.realm.value if hasattr(step.realm, "value") else str(step.realm),
            "p_hat": float(step.p_hat),
            "open": transistor_open,
            "e": float(step.e),
            "c": float(step.c),
        }
        # Finite Dirichlet spectral summaries over engine history (not Riemann).
        # FIX 4: surface zeta_summaries failures explicitly (do not silently drop).
        try:
            haven2_info["zeta"] = self.haven2.zeta_summaries()
        except Exception as exc:
            haven2_info["zeta_error"] = f"{type(exc).__name__}: {exc}"
            notes.append(f"haven2_zeta_summaries_error:{exc}")

        action = str(intent.get("action", "query"))
        # Gates 3dm/control solvers only: ALLOW and (latch open OR action=="query").
        # Latch decision BLOCK below is control/3dm only — mail/calendar/social stay
        # ALLOW when closed and do not consult solver_ok (no solvers on those actions yet).
        solver_ok = decision == "ALLOW" and (
            transistor_open or action == "query"
        )
        if decision == "ALLOW" and action in ("control", "3dm") and not transistor_open:
            decision = "BLOCK"
            if "transistor_closed" not in reasons:
                reasons.append("transistor_closed")
            notes.append(
                "haven2 transistor/latch closed: control/3dm blocked "
                "(GOV_LATCH_CLOSED); query/mail/calendar/social would still be ALLOW"
            )
            solver_ok = False

        solver: Optional[Dict[str, Any]] = None
        qp_tightened: Optional[Dict[str, str]] = None

        # ---- d) imprint 3DM (demo catalog instance) ------------------------
        if solver_ok and action == "3dm":
            try:
                solver = {"kind": "3dm", **self._run_3dm_demo(intent)}
            except Exception as exc:
                # Exception TYPE + keyed digest only, never the message.
                dm_err = _keyed_error_digest(exc)
                notes.append(f"3dm_solver_error:{_digest_tag(dm_err)}")
                solver = {"kind": "3dm", "error": dm_err}
            # Same tighten-only feedback as the control step (#31): a crashed
            # or malformed 3DM run turns the decision into BLOCK, never
            # REVIEW, after the ops layer so a voucher cannot reopen it.
            # Recorded as audit.qp_tightened (solver tightening, any kind).
            dm_reason = self._3dm_failure_reason(solver)
            if dm_reason is not None:
                if dm_reason not in reasons:
                    reasons.append(dm_reason)
                tightened = self._tighten(decision, "BLOCK")
                if tightened != decision:
                    notes.append(
                        f"{dm_reason}: stack tightens {decision} -> {tightened} "
                        "after 3dm step"
                    )
                    qp_tightened = {"from": decision, "to": tightened, "reason": dm_reason}
                decision = tightened

        # ---- e) CLF-CBF-QP one step ----------------------------------------
        if solver_ok and action == "control":
            try:
                solver = {"kind": "control", **self._run_qp_step(intent)}
            except Exception as exc:
                # Exception TYPE + keyed digest only, never the message.
                qp_err = _keyed_error_digest(exc)
                notes.append(f"qp_solver_error:{_digest_tag(qp_err)}")
                solver = {"kind": "control", "error": qp_err}
            # Feed the controller's safety signal back into governance
            # (tighten-only: ALLOW/REVIEW -> BLOCK; never loosened, and it runs after
            # the ops layer so an approval voucher cannot reopen it). The ops
            # layer (CGE) has already written its audit entry with the
            # pre-solver decision; the final decision is appended below as a
            # linked "stack_final" audit entry (audit.final_entry_id).
            qp_reason = self._qp_failure_reason(solver)
            if qp_reason is not None:
                if qp_reason not in reasons:
                    reasons.append(qp_reason)
                tightened = self._tighten(decision, "BLOCK")
                if tightened != decision:
                    notes.append(
                        f"{qp_reason}: stack tightens {decision} -> {tightened} "
                        "after control step; final decision appended as a linked "
                        "audit entry"
                    )
                    qp_tightened = {"from": decision, "to": tightened, "reason": qp_reason}
                decision = tightened

        # Off-box anchoring lag (docs/AUDIT_ANCHORING.md): tighten-only. Past
        # max_unanchored_rows, or with the anchor store unreadable, the action
        # is BLOCKed; the audit rows are still written (and linked below).
        guard = self.anchor_write_guard
        if guard is not None:
            try:
                verdict, why = guard.check()
            except Exception as exc:
                verdict, why = "BLOCK", f"anchor_guard_error:{type(exc).__name__}"
            if verdict != "ALLOW":
                if "audit_anchor_lag" not in reasons:
                    reasons.append("audit_anchor_lag")
                notes.append(f"audit_anchor_guard:{why}")
                decision = self._tighten(decision, "BLOCK")

        # Meta layers (docs/META_LAYERS.md): opt-in, tighten-only. Each layer
        # gives a floor (None / REVIEW / BLOCK); an exception, a malformed
        # result or bad input is BLOCK. Their result is logged below in a
        # linked row even when the decision did not change.
        meta: Optional[Dict[str, Any]] = None
        if self.collapse_monitor is not None or self.topology_monitor is not None:
            pre_meta_decision = decision
            decision, meta = self._apply_meta_layers(decision, reasons, notes)
            meta["pre_meta_decision"] = pre_meta_decision
            if not entry_id:
                # Nowhere to log the meta record: never let that pass silently.
                if "meta_record_not_logged" not in reasons:
                    reasons.append("meta_record_not_logged")
                decision = self._tighten(decision, "BLOCK")

        # Record the final decision in the signed audit chain whenever the
        # stack tightened what the ops layer logged (HAIS cap, latch, QP).
        # The original row is never edited: a linked "stack_tightened" entry
        # is appended to the same hash chain (and advances the truncation
        # anchor). Tighten-only: we only ever append a stricter decision.
        #
        # Everything that explains the override goes in the *intent*, which
        # is inside the hashed + signed body: the overridden entry id AND its
        # entry_hash (so the link survives concurrent writers landing between
        # the two rows), from/to, reasons and qp_tightened. ``metadata`` and
        # ``policy_reasons`` columns are NOT covered by the entry hash, so
        # they only mirror the signed intent for convenience.
        # If the lookup or the write fails the decision stays (or becomes)
        # BLOCK.
        ops_decision = result.get("decision")
        final_entry_id: Optional[str] = None
        final_write_error: Optional[Dict[str, Any]] = None
        final_write_trace: Optional[Dict[str, Any]] = None
        meta_record: Optional[Dict[str, Any]] = None
        if entry_id and ops_decision and (decision != ops_decision or meta is not None):
            overridden_hash: Optional[str] = None
            try:
                overridden_hash = self.engine.storage.entry_hash_of(entry_id)
                if not overridden_hash:
                    raise LookupError(f"overridden entry {entry_id} not found in audit_log")
                link = {
                    "stack_final_for": entry_id,
                    "overrides_entry_id": entry_id,
                    "overrides_entry_hash": overridden_hash,
                    "from": ops_decision,
                    "to": decision,
                    "reasons": list(reasons),
                    **({"qp_tightened": qp_tightened} if qp_tightened else {}),
                }
                if meta is not None:
                    # chain_head: the head this row is appended after (its
                    # prev_hash in the single-writer case; checked below).
                    meta_record = self._meta_record(
                        decision, meta, getattr(self.engine.storage, "_last_hash", None)
                    )
                    link["pre_meta_decision"] = meta["pre_meta_decision"]
                    link["meta_layers"] = meta["layers"]
                    link["meta_record"] = meta_record
                final_entry_id = self.engine.storage.log_decision(
                    intent=link,
                    decision=decision,
                    result="stack_tightened" if decision != ops_decision else "stack_meta_checked",
                    verification_score=0.3,
                    risk_signal=risk_signal,
                    anomaly_signal=0.0,
                    policy_reasons=list(reasons),
                    metadata={k: v for k, v in link.items() if k != "stack_final_for"},
                    engine_version="GovernedStack final-decision",
                    enqueue_review=False,
                )
                if meta_record is not None:
                    self._check_meta_chain_head(final_entry_id, meta_record, notes)
            except Exception as exc:
                # Exception TYPE (+ keyed digest of the message) only, never
                # the message: storage-layer text can carry query values/content.
                final_write_error = self._error_digest(exc)
                notes.append(f"audit_final_write_failed:{final_write_error['error_class']}")
                if "audit_final_write_failed" not in reasons:
                    reasons.append("audit_final_write_failed")
                decision = self._tighten(decision, "BLOCK")
                # Leave a trace of the failure itself: a minimal signed row
                # in the chain, else a hashed line in the fallback file.
                # Never raises; the decision is BLOCK either way.
                final_write_trace = self._record_final_write_failure(
                    entry_id=entry_id,
                    overridden_hash=overridden_hash,
                    ops_decision=ops_decision,
                    decision=decision,
                    reasons=list(reasons),
                    exc=exc,
                    risk_signal=risk_signal,
                )
                if final_write_trace.get("fallback_error"):
                    fe = final_write_trace["fallback_error"]
                    notes.append(f"audit_final_trace_lost:{_digest_tag(fe)}")

        if meta is not None:
            # Envelope copy carries the FINAL decision (a failed link write
            # above can still tighten it to BLOCK after the row was built).
            base = meta_record if meta_record is not None else self._meta_record(
                decision, meta, getattr(self.engine.storage, "_last_hash", None))
            meta_record = {**base, "decision": decision}
        code = map_error_code(decision=decision, reasons=reasons, notes=notes)
        return self._envelope(
            decision=decision,
            reasons=reasons,
            entry_id=entry_id,
            hais={
                "cap": cap,
                "risk": float(hais_metrics["risk_metric"]),
                "instability": float(hais_metrics["instability"]),
                "S": float(hais_metrics["S"]),
                "tau": float(hais_metrics["tau"]),
                "r_prime": float(hais_metrics["r_prime"]),
                "delta_r_prime": float(hais_metrics["delta_r_prime"]),
            },
            haven2=haven2_info,
            solver=solver,
            audit={
                "ops_decision": result.get("decision"),
                "logged": result.get("logged"),
                "risk_signal": risk_signal,
                "attestations": ops.get("attestations"),
                **({"qp_tightened": qp_tightened} if qp_tightened else {}),
                **({"final_entry_id": final_entry_id} if final_entry_id else {}),
                **({"final_write_error": final_write_error} if final_write_error else {}),
                **({"final_write_trace": final_write_trace} if final_write_trace else {}),
                **({"meta_layers": meta["layers"], "meta_record": meta_record} if meta is not None else {}),
            },
            notes=notes or None,
            error_code=code,
        )

    # ------------------------------------------------------------------
    # Meta layers (collapse analytics, governance topology)
    # ------------------------------------------------------------------

    _META_LEVEL_FLOOR = {"OK": "ALLOW", "WARN": "REVIEW", "COLLAPSE": "BLOCK", "BLOCK": "BLOCK"}
    _META_CODES = frozenset({
        "approval_drift", "review_rubber_stamp", "review_backlog", "review_concentration",
        "review_approval_ratio", "margin_erosion", "delegation_cycle", "rule_cycle",
        "forbidden_reachable", "invalid_input", "insufficient_data",
    })

    def _apply_meta_layers(self, decision: str, reasons: list, notes: list):
        """Run each present meta layer; tighten ``decision`` by its floor.

        Returns ``(decision, meta)``. Fail-closed: an exception, an unknown
        level or floor, a score outside [0, 1] or an unserialisable summary is
        BLOCK with score 0.0 and reason code ``invalid_input``. A layer's
        floor is the stricter of what it reports and what its level implies.
        """
        ctx = {
            "storage": self.engine.storage,
            "risk_review_threshold": self.engine.config.get("risk_review_threshold"),
        }
        layers: Dict[str, Any] = {}
        scores: Dict[str, Optional[float]] = {"collapse": None, "topology": None}
        codes: list = []
        for name, mon, score_attr in (
            ("collapse", self.collapse_monitor, "health_score"),
            ("topology", self.topology_monitor, "topology_score"),
        ):
            if mon is None:
                continue
            try:
                res = mon.check(ctx)
                summary = res.to_audit()
                level = summary["level"]
                reported = res.floor
                if reported is not None and _denial(reported) != reported:
                    raise ValueError("meta layer floor is not None/REVIEW/BLOCK")
                floor = self._tighten(reported or "ALLOW", self._META_LEVEL_FLOOR.get(level, "BLOCK"))
                score = getattr(res, score_attr)
                if type(score) is not float or not 0.0 <= score <= 1.0:
                    raise ValueError("meta layer score is not a float in [0, 1]")
                rc = [c for c in res.reason_codes]
                if any(type(c) is not str or c not in self._META_CODES for c in rc):
                    raise ValueError("meta layer reason code not recognised")
                json.dumps(summary, sort_keys=True, allow_nan=False)
                if "invalid_input" in rc:
                    floor, score = "BLOCK", 0.0
            except Exception as exc:
                level, floor, score, rc = "ERROR", "BLOCK", 0.0, ["invalid_input"]
                summary = {"layer": name, "level": "ERROR", "floor": "BLOCK",
                           "error": type(exc).__name__}
            layers[name] = summary
            scores[name] = score
            codes.extend(c for c in rc if c not in codes)
            if floor != "ALLOW":
                tag = f"meta_{name}:{level}"
                if tag not in reasons:
                    reasons.append(tag)
                tightened = self._tighten(decision, floor)
                if tightened != decision:
                    notes.append(f"{tag}: stack tightens {decision} -> {tightened}")
                decision = tightened
        try:
            rule_hash: Optional[str] = self._rule_hash()
        except Exception:
            rule_hash = None
            codes.extend(c for c in ["invalid_input"] if c not in codes)
            if "meta_rule_hash_unavailable" not in reasons:
                reasons.append("meta_rule_hash_unavailable")
            decision = self._tighten(decision, "BLOCK")
        return decision, {"layers": layers, "scores": scores, "codes": codes, "rule_hash": rule_hash}

    def _rule_hash(self) -> str:
        """sha256 of the active policy spec and decision thresholds.

        main has no stored rule-set hash yet, so this hashes what the ops
        engine actually decides with: the PolicySpec in force (after any
        reload_policy_spec) and its risk/integrity thresholds, plus the
        stack's HAIS cap throttle.
        """
        import dataclasses as _dc

        cfg = self.engine.config
        body = {
            "policy_spec": _dc.asdict(self.engine.policy_engine.spec),
            "thresholds": {k: cfg.get(k) for k in (
                "risk_block_threshold", "risk_review_threshold",
                "integrity_block_threshold", "max_actions_per_user_per_hour")},
            "cap_throttle": self.CAP_THROTTLE,
        }
        raw = json.dumps(body, sort_keys=True, separators=(",", ":"), allow_nan=False)
        return hashlib.sha256(("policy-rules-v1:" + raw).encode()).hexdigest()

    @staticmethod
    def _meta_record(decision: str, meta: Dict[str, Any], chain_head: Any) -> Dict[str, Any]:
        """The per-decision combined record (keys sorted when serialised)."""
        return {
            "decision": decision,
            "health_score": meta["scores"]["collapse"],
            "topology_score": meta["scores"]["topology"],
            "rule_hash": meta["rule_hash"],
            "chain_head": chain_head if isinstance(chain_head, str) else None,
            "reasons": list(meta["codes"]),
        }

    @staticmethod
    def meta_record_json(record: Dict[str, Any]) -> str:
        """Deterministic JSON for a meta record: sorted keys, no NaN/inf."""
        return json.dumps(record, sort_keys=True, separators=(",", ":"), allow_nan=False)

    def _check_meta_chain_head(self, entry_id: str, record: Dict[str, Any], notes: list) -> None:
        """Note (not hide) a concurrent writer that moved the head between read and append."""
        try:
            row = self.engine.storage.conn.execute(
                "SELECT prev_hash FROM audit_log WHERE id = ?", (entry_id,)
            ).fetchone()
            prev = row[0] if row is not None else None
        except Exception:
            prev = None
        if prev != record.get("chain_head"):
            notes.append("meta_record_chain_head_mismatch")

    # ------------------------------------------------------------------
    # Final-decision audit failure trace
    # ------------------------------------------------------------------

    FALLBACK_GENESIS = "0" * 64
    _FALLBACK_THREAD_LOCK = threading.Lock()

    @staticmethod
    def _error_digest(exc: BaseException) -> Dict[str, Any]:
        """Exception class + size bucket + keyed HMAC of its message, never the text.

        One shared helper (``governed_stack.error_digest``) for every path.
        No unkeyed hash and no exact length: those are brute-forceable for
        short or predictable text. Without a configured key: class + bucket.
        """
        return _keyed_error_digest(exc)

    def _fallback_path(self) -> Optional[str]:
        """Path of the append-only fallback file (None if none can be derived).

        ``config["audit_fallback_path"]`` wins; otherwise it sits next to a
        file-backed audit DB as ``<db>.final_write_failures.jsonl``.
        """
        p = self.config.get("audit_fallback_path")
        if p:
            return str(p)
        db = str(getattr(self.engine.storage, "db_path", "") or "")
        if not db or db == ":memory:" or db.startswith("file:"):
            return None
        return db + ".final_write_failures.jsonl"

    def _record_final_write_failure(
        self,
        *,
        entry_id: str,
        overridden_hash: Optional[str],
        ops_decision: str,
        decision: str,
        reasons: list,
        exc: BaseException,
        risk_signal: Any,
    ) -> Dict[str, Any]:
        """Leave a durable trace when the linked final-decision write failed.

        1. One minimal BLOCK row (``result=stack_final_write_failed``) via
           ``log_decision``; the failure facts sit in the signed intent.
        2. If that also fails: one JSON line appended (O_APPEND + fsync) to
           the fallback file, carrying its own sha256, the previous line's
           sha256 and the last known chain tip / seq.

        Never raises and never changes the decision (the caller has already
        tightened to BLOCK).
        """
        storage = self.engine.storage
        # A failed commit can leave this thread's connection mid-transaction
        # with the half-written row; roll it back so the trace row does not
        # commit it alongside (it would carry a stale prev_hash).
        try:
            storage.conn.rollback()
        except Exception:
            pass
        facts: Dict[str, Any] = {
            "stack_final_write_failed_for": entry_id,
            **({"overrides_entry_hash": overridden_hash} if overridden_hash else {}),
            "from": ops_decision,
            "to": decision,
            **self._error_digest(exc),
        }
        trace: Dict[str, Any] = {"kind": None}
        try:
            trace_id = storage.log_decision(
                intent=facts,
                decision="BLOCK",
                result="stack_final_write_failed",
                verification_score=0.0,
                risk_signal=risk_signal,
                anomaly_signal=0.0,
                policy_reasons=list(reasons),
                metadata=dict(facts),
                engine_version="GovernedStack final-write-failure",
                enqueue_review=False,
            )
            return {"kind": "audit_row", "entry_id": trace_id}
        except Exception as trace_exc:
            trace["trace_row_error"] = self._error_digest(trace_exc)
            try:
                storage.conn.rollback()
            except Exception:
                pass

        path = self._fallback_path()
        record = {
            "ts": time.time(),
            "event": "stack_final_write_failed",
            **facts,
            "reasons": list(reasons),
            "primary_error": self._error_digest(exc),
            "trace_row_error": trace["trace_row_error"],
            "chain_tip": getattr(storage, "_last_hash", None),
            "chain_seq": getattr(storage, "_seq", None),
        }
        try:
            if not path:
                raise RuntimeError("no audit_fallback_path configured for a non-file audit DB")
            digest = self._append_fallback_record(path, record)
            trace.update(kind="fallback_file", path=path, sha256=digest,
                         chain_tip=self._json_safe(record["chain_tip"]))
        except Exception as fb_exc:
            trace["kind"] = "lost"
            trace["fallback_error"] = self._error_digest(fb_exc)
            # JSON-safe copy: an unserialisable value is replaced by its type
            # name, never str(value) (structured_log would otherwise apply
            # default=str and could leak content).
            trace["record"] = self._json_safe(record)
        structured_log("audit_final_write_failed", entry_id=entry_id, trace=trace)
        return trace

    @classmethod
    def _json_safe(cls, obj: Any, _depth: int = 0) -> Any:
        """Copy of ``obj`` with only JSON types; others become a type marker.

        Never calls ``str()`` on an unknown object, so its text cannot leak.
        """
        if obj is None or isinstance(obj, (bool, int, str)):
            return obj
        if isinstance(obj, float):
            return obj if obj == obj and obj not in (float("inf"), float("-inf")) else repr(obj)
        if _depth > 20:
            return "<too-deep>"
        if isinstance(obj, dict):
            return {
                (k if isinstance(k, str) else f"<key:{type(k).__name__}>"): cls._json_safe(v, _depth + 1)
                for k, v in obj.items()
            }
        if isinstance(obj, (list, tuple)):
            return [cls._json_safe(v, _depth + 1) for v in obj]
        return f"<unserialisable:{type(obj).__name__}>"

    @staticmethod
    def _fallback_dumps(obj: Any) -> str:
        """Canonical JSON for fallback lines: no default=str, no NaN/inf.

        An unserialisable or non-finite value raises (TypeError/ValueError),
        so the record fails into the ``lost`` tier instead of being written
        with str() of an arbitrary object.
        """
        return json.dumps(obj, sort_keys=True, allow_nan=False)

    @classmethod
    def _append_fallback_record(cls, path: str, record: Dict[str, Any]) -> str:
        """Append one hash-linked line; return its sha256.

        The tail read and the append happen under one exclusive lock so two
        failures can never link to the same ``prev_sha256`` (no fork):
        a process-wide thread lock plus ``fcntl.flock(LOCK_EX)`` on the file
        itself, which also excludes other processes and other stacks. The
        file is opened once (O_RDWR|O_APPEND|O_CREAT, mode 0o600), read and
        appended through the same descriptor, and fsynced before unlock.

        Partial lines: if the file does not end in ``\n`` (an earlier crash
        mid-write), the new line starts with ``\n`` so the torn fragment
        stays its own (invalid) line and is not glued onto this record. A
        short or failed write is truncated back to the pre-write size under
        the lock, then raises (caller -> ``lost``). On first creation the
        parent directory is fsynced (best effort, POSIX).
        Mutates ``record["prev_sha256"]``.
        """
        # Fail before touching the file if the record cannot be serialised.
        cls._fallback_dumps({**record, "prev_sha256": cls.FALLBACK_GENESIS})
        with cls._FALLBACK_THREAD_LOCK:
            fd = os.open(path, os.O_RDWR | os.O_APPEND | os.O_CREAT, 0o600)
            try:
                if _fcntl is not None:
                    _fcntl.flock(fd, _fcntl.LOCK_EX)
                try:
                    st = os.fstat(fd)
                    if st.st_mode & 0o077:
                        try:  # tighten a pre-existing, looser file
                            os.fchmod(fd, 0o600)
                        except OSError:
                            pass
                    size = st.st_size
                    record["prev_sha256"] = cls._tail_sha(fd, size)
                    canon = cls._fallback_dumps(record)
                    digest = hashlib.sha256(canon.encode()).hexdigest()
                    line = cls._fallback_dumps({"record": record, "sha256": digest}) + "\n"
                    data = line.encode()
                    if size > 0 and os.pread(fd, 1, size - 1) != b"\n":
                        data = b"\n" + data  # isolate a torn previous line
                    try:
                        written = os.write(fd, data)
                        if written != len(data):
                            raise OSError(f"short write to fallback file ({written}/{len(data)})")
                    except BaseException:
                        try:  # leave no partial line behind
                            os.ftruncate(fd, size)
                            os.fsync(fd)
                        except OSError:
                            pass
                        raise
                    os.fsync(fd)
                    if size == 0:
                        cls._fsync_parent_dir(path)
                    return digest
                finally:
                    if _fcntl is not None:
                        _fcntl.flock(fd, _fcntl.LOCK_UN)
            finally:
                os.close(fd)

    @staticmethod
    def _fsync_parent_dir(path: str) -> None:
        """Best-effort fsync of the parent directory (new-file durability)."""
        if os.name != "posix":
            return
        try:
            dfd = os.open(os.path.dirname(os.path.abspath(path)) or ".",
                          os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        except OSError:
            return
        try:
            os.fsync(dfd)
        except OSError:
            pass
        finally:
            os.close(dfd)

    @staticmethod
    def _record_line_sha(raw: bytes) -> Optional[str]:
        """The ``sha256`` of a well-formed fallback line, else None."""
        try:
            doc = json.loads(raw.decode("utf-8"))
            digest = doc["sha256"]
            if not isinstance(doc.get("record"), dict):
                return None
        except Exception:
            return None
        if isinstance(digest, str) and len(digest) == 64 and all(c in "0123456789abcdef" for c in digest):
            return digest
        return None

    @classmethod
    def _tail_sha(cls, fd: int, size: int) -> str:
        """sha256 of the last well-formed line, read backwards via pread.

        Lines that are not a well-formed record (a torn fragment from a
        crash mid-write, or other garbage) are skipped for *linking* only;
        ``verify_fallback_file`` still reports the first such line as the
        break, so nothing is hidden. Genesis if no well-formed line exists.
        """
        pos, carry = size, b""
        while pos > 0:
            start = max(0, pos - 4096)
            buf = os.pread(fd, pos - start, start) + carry
            pos = start
            parts = buf.split(b"\n")
            # parts[0] may be an incomplete line unless we reached offset 0
            carry = parts[0] if pos > 0 else b""
            complete = parts[1:] if pos > 0 else parts
            for raw in reversed(complete):
                if raw.strip():
                    digest = cls._record_line_sha(raw)
                    if digest is not None:
                        return digest
        return cls.FALLBACK_GENESIS

    @classmethod
    def _last_fallback_sha(cls, path: str) -> str:
        """sha256 of the last line in the fallback file (genesis if none)."""
        if not os.path.exists(path):
            return cls.FALLBACK_GENESIS
        fd = os.open(path, os.O_RDONLY)
        try:
            return cls._tail_sha(fd, os.fstat(fd).st_size)
        finally:
            os.close(fd)

    @classmethod
    def verify_fallback_file(cls, path: str) -> Dict[str, Any]:
        """Recompute every line's sha256 and its prev_sha256 link.

        Returns ``{"valid": True, "records": n}`` or, at the FIRST break,
        ``{"valid": False, "line": i, "error": ..., "records_ok": n}``.
        Never raises on file content: a torn/unparseable line (including bad
        UTF-8), a non-object record, an edited record, a reordered or
        deleted middle line are all reported as a break. Blank lines are
        ignored. Error strings carry no file content.
        """
        prev = cls.FALLBACK_GENESIS
        n = 0
        with open(path, "rb") as fh:
            for i, raw in enumerate(fh, 1):
                if not raw.strip():
                    continue
                try:
                    doc = json.loads(raw.decode("utf-8"))
                    rec, digest = doc["record"], doc["sha256"]
                    if not isinstance(rec, dict) or not isinstance(digest, str):
                        raise TypeError("record/sha256 have wrong types")
                    canon = cls._fallback_dumps(rec)
                except Exception as e:
                    return {"valid": False, "line": i, "error": f"unparseable:{type(e).__name__}",
                            "records_ok": n}
                if hashlib.sha256(canon.encode()).hexdigest() != digest:
                    return {"valid": False, "line": i, "error": "sha256 mismatch", "records_ok": n}
                if rec.get("prev_sha256") != prev:
                    return {"valid": False, "line": i, "error": "prev_sha256 mismatch", "records_ok": n}
                prev = digest
                n += 1
        return {"valid": True, "records": n}

    # ------------------------------------------------------------------
    # Solvers
    # ------------------------------------------------------------------

    def _run_3dm_demo(self, intent: dict) -> Dict[str, Any]:
        """One small catalog/demo instance — not the full 6-instance suite."""
        self._ensure_imprint()
        import numpy as np
        from imprint import SuperpositionSampler, generate_demo
        from imprint.enumerator import enumerate_S_L, matching_key
        from imprint.verifier import SoftVerifier

        inst = generate_demo()
        S, L = enumerate_S_L(inst)
        soft = SoftVerifier()
        soft.train_on_instance(inst, S)
        sampler = SuperpositionSampler(inst, S, soft, mode="reversed")
        L_labels = {matching_key(M) for M in L}
        hit = sampler.hit_probability(L_labels)
        seed = int(intent.get("seed", 0))
        collapsed = sampler.collapse(np.random.default_rng(seed))
        # collapse returns a matching key (tuple of triples)
        key = collapsed if isinstance(collapsed, tuple) else matching_key(collapsed)
        return {
            "instance": inst.name,
            "abs_S": len(S),
            "abs_L": len(L),
            "matching_key": str(key),
            "hit_imprint_reversed": float(hit),
            "in_L": key in L_labels,
        }

    def _run_qp_step(self, intent: dict) -> Dict[str, Any]:
        import numpy as np

        qp = self._ensure_qp()
        u_nom = float(intent.get("u_nom", 5.0))
        x = intent.get("x")
        if x is None:
            x = np.array([0.8, 0.5], dtype=float)  # near barrier, needs filter
        else:
            x = np.asarray(x, dtype=float).reshape(2)
        sol = qp.solve(x, u_nom)
        return {
            "u": float(sol["u"]),
            "h": float(sol["h"]),
            "p": float(x[0]),
            "v": float(x[1]),
            "u_nom": u_nom,
            "status": sol.get("status"),
            "feasible": bool(sol.get("feasible")),
            "fail_closed": bool(sol.get("fail_closed", False)),
        }

    _DECISION_RANK = {"ALLOW": 0, "REVIEW": 1, "BLOCK": 2}
    _QP_OK_STATUSES = frozenset({"optimal"})

    @classmethod
    def _tighten(cls, current: str, floor: str) -> str:
        """Return the stricter of two decisions (ALLOW < REVIEW < BLOCK).

        Unknown labels rank as BLOCK so tightening never loosens.
        """
        rank = cls._DECISION_RANK
        cur = (current or "BLOCK").upper()
        if rank.get(cur, 2) >= rank.get(floor, 2):
            return cur if cur in rank else "BLOCK"
        return floor

    @classmethod
    def _qp_failure_reason(cls, solver: Optional[Dict[str, Any]]) -> Optional[str]:
        """Reason string if a control-step solver result is not a healthy solve."""
        if not solver or solver.get("kind") != "control":
            return None
        if "error" in solver:
            return "qp_solver_error"
        status = str(solver.get("status"))
        if (
            solver.get("feasible") is not True
            or solver.get("fail_closed")
            or status not in cls._QP_OK_STATUSES
        ):
            return f"qp_not_feasible:{status}"
        return None

    _3DM_REQUIRED = ("instance", "abs_S", "abs_L", "matching_key", "hit_imprint_reversed", "in_L")

    @classmethod
    def _3dm_failure_reason(cls, solver: Optional[Dict[str, Any]]) -> Optional[str]:
        """Reason string if a 3DM solver result is not a usable run.

        Fails closed on an exception, a missing field, a non-finite or
        out-of-range hit probability, or non-integer/negative set sizes.
        A legitimate sampler miss (``in_L`` False) is a result, not a failure.
        """
        import math

        if not solver or solver.get("kind") != "3dm":
            return None
        if "error" in solver:
            return "3dm_solver_error"
        missing = [k for k in cls._3DM_REQUIRED if k not in solver]
        if missing:
            return f"3dm_result_invalid:missing:{','.join(missing)}"
        hit = solver.get("hit_imprint_reversed")
        if isinstance(hit, bool) or not isinstance(hit, (int, float)) or not math.isfinite(hit) or not 0.0 <= hit <= 1.0:
            return "3dm_result_invalid:hit_imprint_reversed"
        for k in ("abs_S", "abs_L"):
            v = solver.get(k)
            if isinstance(v, bool) or not isinstance(v, int) or v < 0:
                return f"3dm_result_invalid:{k}"
        if not isinstance(solver.get("in_L"), bool):
            return "3dm_result_invalid:in_L"
        return None

    # ------------------------------------------------------------------
    # Envelope helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _empty_hais() -> Dict[str, Optional[float]]:
        return {
            "cap": None,
            "risk": None,
            "instability": None,
            "S": None,
            "tau": None,
            "r_prime": None,
            "delta_r_prime": None,
        }

    def _haven2_snapshot(self, step) -> Dict[str, Any]:
        if step is None:
            return {
                "realm": self.haven2.realm.value
                if hasattr(self.haven2.realm, "value")
                else str(self.haven2.realm),
                "p_hat": float(self.haven2.p_hat),
                "open": False,
            }
        return {
            "realm": step.realm.value if hasattr(step.realm, "value") else str(step.realm),
            "p_hat": float(step.p_hat),
            "open": bool(step.open),
        }

    @staticmethod
    def _envelope(
        *,
        decision: str,
        reasons: list,
        entry_id,
        hais: dict,
        haven2: dict,
        solver: Optional[dict] = None,
        audit: Optional[dict] = None,
        notes: Optional[list] = None,
        error_code: Optional[str] = None,
    ) -> dict:
        out: Dict[str, Any] = {
            "decision": decision,
            "reasons": reasons,
            "entry_id": entry_id,
            "hais": hais,
            "haven2": haven2,
        }
        if solver is not None:
            out["solver"] = solver
        if audit is not None:
            out["audit"] = audit
        if notes:
            out["notes"] = notes
        if error_code:
            out["error_code"] = error_code
        return out
