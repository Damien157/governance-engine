"""Write hostguard alarms into Haven's signed audit log.

hostguard stays standard-library only: this adapter takes any object with
Haven's ``AuditStorage.log_decision`` signature (duck-typed), so the
package never imports the governance engine.

Each alarm becomes one signed, hash-chained row:

* ``result``: ``"hostguard"``; ``engine_version``: ``"hostguard <version>"``;
* ``decision``: BLOCK for a ransomware BLOCK or a tampered baseline, REVIEW
  for a SUSPICIOUS process, integrity findings or a triage hit;
* ``metadata.hostguard``: what was seen (kind, host, verdict, reasons,
  counts), so an auditor can read it back and haven-uev can check the chain.

hostguard never writes ALLOW rows: a clean check is not evidence of anything
an auditor needs, and the verifier treats ALLOW rows it cannot replay as
INDETERMINATE.

Fail closed: if the audit write fails, the exception propagates. A host
monitor that cannot record an alarm must treat that as an alarm too. A
ransomware escalation is logged once per process per level (OK ->
SUSPICIOUS -> BLOCK), so a latched process does not flood the log.
"""
from __future__ import annotations

from typing import Any, Dict, List, Optional

from .integrity import BaselineTamperError, IntegrityReport
from .ransomware import FileEvent, RansomwareDetector, Verdict
from .triage import TriageResult

_MAX_LISTED = 50
_RANK = {Verdict.OK: 0, Verdict.SUSPICIOUS: 1, Verdict.BLOCK: 2}


class HavenAlarmLog:
    def __init__(self, storage: Any, host: str, *, environment_id: str = "default") -> None:
        if not callable(getattr(storage, "log_decision", None)):
            raise TypeError("storage must provide Haven's log_decision")
        if type(host) is not str or not host.strip():
            raise ValueError("host must be a non-empty string")
        from . import __version__
        self.storage = storage
        self.host = host
        self.environment_id = environment_id
        self.engine_version = f"hostguard {__version__}"
        self._logged: Dict[int, Verdict] = {}

    def _log(self, kind: str, decision: str, detail: Dict[str, Any], reasons: List[str]) -> str:
        if decision not in ("REVIEW", "BLOCK"):
            raise ValueError("hostguard only records REVIEW or BLOCK alarms")
        body = {"kind": kind, "host": self.host, **detail}
        return self.storage.log_decision(
            intent={"source": "hostguard", "kind": kind, "host": self.host},
            decision=decision,
            result="hostguard",
            verification_score=0.0,
            risk_signal=1.0 if decision == "BLOCK" else 0.5,
            anomaly_signal=1.0,
            policy_reasons=[f"hostguard:{kind}"] + [str(r) for r in reasons[:_MAX_LISTED]],
            metadata={"hostguard": body},
            engine_version=self.engine_version,
            environment_id=self.environment_id,
        )

    # -- ransomware -------------------------------------------------------
    def observe(self, detector: RansomwareDetector, ev: FileEvent) -> Verdict:
        """Feed one event to the detector; log any escalation. Returns the verdict."""
        v = detector.observe(ev)
        prev = self._logged.get(ev.pid, Verdict.OK)
        if _RANK[v] > _RANK[prev]:
            self._log("ransomware", "BLOCK" if v is Verdict.BLOCK else "REVIEW",
                      {"pid": ev.pid, "verdict": v.value, "path": ev.path, "t": ev.t},
                      detector.reasons(ev.pid))
            self._logged[ev.pid] = v
        return v

    def reset(self, detector: RansomwareDetector, pid: int, operator: str) -> str:
        """An operator clearing a latched process is itself recorded (REVIEW)."""
        if type(operator) is not str or not operator.strip():
            raise ValueError("operator must be named")
        was = detector.verdict(pid)
        entry = self._log("ransomware_reset", "REVIEW",
                          {"pid": pid, "was": was.value, "operator": operator}, [f"reset by {operator}"])
        detector.reset(pid)
        self._logged.pop(pid, None)
        return entry

    # -- integrity --------------------------------------------------------
    def integrity(self, report: IntegrityReport, baseline: str) -> Optional[str]:
        """Log integrity findings (REVIEW). Returns the entry id, or None when clean."""
        if report.clean:
            return None
        counts = {k: len(getattr(report, k)) for k in
                  ("added", "removed", "modified", "mode_changed", "unreadable")}
        listed = {k: getattr(report, k)[:_MAX_LISTED] for k in counts}
        reasons = [f"{k}:{n}" for k, n in counts.items() if n]
        return self._log("integrity", "REVIEW", {"baseline": baseline, "counts": counts, "paths": listed},
                         reasons)

    def tamper(self, error: BaselineTamperError, baseline: str) -> str:
        """A baseline that fails verification is a BLOCK-level alarm."""
        return self._log("baseline_tamper", "BLOCK", {"baseline": baseline, "error": str(error)[:200]},
                         ["baseline signature failed"])

    # -- triage -----------------------------------------------------------
    def triage(self, result: TriageResult, min_score: int = 3) -> Optional[str]:
        if result.score < min_score:
            return None
        return self._log("triage", "REVIEW", {"path": result.path, "score": result.score}, result.reasons)
