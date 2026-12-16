"""Behavioural ransomware detector over a stream of file events.

Ransomware has a recognisable shape regardless of family: one process
rewrites many user files, the new content looks like ciphertext, and files
are often renamed to an unfamiliar extension or deleted after an encrypted
copy is written.

Two sliding windows per process:

* a short window (default 10 s) catches the classic burst: encrypted writes,
  odd renames and deletes, weighted and summed;
* a long window (default 1 h) catches low-and-slow encryption that stays
  under the burst rate. It counts only encrypted writes and odd renames, not
  deletes, so ordinary clean-ups cannot trip it.

The verdict is a latch: once a process trips, it stays tripped until an
operator calls ``reset``. A quiet period does not clear an alert on its own,
because "stopped encrypting" is not "safe". Touching a canary file is an
immediate BLOCK.
"""
from __future__ import annotations

import math
from collections import defaultdict, deque
from dataclasses import dataclass, field
from enum import Enum
from pathlib import PurePath


class Verdict(str, Enum):
    OK = "OK"
    SUSPICIOUS = "SUSPICIOUS"
    BLOCK = "BLOCK"


_RANK = {Verdict.OK: 0, Verdict.SUSPICIOUS: 1, Verdict.BLOCK: 2}


@dataclass(frozen=True)
class FileEvent:
    t: float                 # seconds, monotonic
    pid: int
    op: str                  # "write" | "rename" | "delete"
    path: str
    new_path: str | None = None          # for renames
    became_encrypted: bool = False       # writes: content now looks encrypted and did not before


@dataclass
class DetectorConfig:
    window_s: float = 10.0
    suspicious_score: float = 5.0
    block_score: float = 15.0
    # Low-and-slow: encrypted writes and odd renames over a long window.
    long_window_s: float = 3600.0
    long_suspicious_score: float = 20.0
    long_block_score: float = 60.0
    w_encrypted_write: float = 1.0
    w_odd_rename: float = 1.0
    w_delete: float = 0.5
    w_canary: float = 100.0   # touching a canary file is an immediate BLOCK
    common_exts: frozenset[str] = frozenset({
        ".txt", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".pdf",
        ".jpg", ".jpeg", ".png", ".gif", ".mp3", ".mp4", ".zip", ".csv",
        ".json", ".xml", ".html", ".py", ".md", ".odt", ".bak", ".tmp", "",
    })

    def validate(self) -> None:
        """Refuse settings that would quietly disable detection."""
        nums = {k: getattr(self, k) for k in (
            "window_s", "suspicious_score", "block_score", "long_window_s",
            "long_suspicious_score", "long_block_score", "w_encrypted_write",
            "w_odd_rename", "w_delete", "w_canary")}
        for k, v in nums.items():
            if type(v) not in (int, float) or not math.isfinite(v) or v <= 0:
                raise ValueError(f"DetectorConfig.{k} must be a finite number > 0, got {v!r}")
        if not self.suspicious_score <= self.block_score:
            raise ValueError("suspicious_score must not exceed block_score")
        if not self.long_suspicious_score <= self.long_block_score:
            raise ValueError("long_suspicious_score must not exceed long_block_score")
        if not self.long_window_s >= self.window_s:
            raise ValueError("long_window_s must be at least window_s")
        if self.w_canary < self.block_score:
            raise ValueError("w_canary must be at least block_score (a canary is an immediate BLOCK)")


@dataclass
class _ProcState:
    events: deque = field(default_factory=deque)        # (t, weight), short window
    slow_events: deque = field(default_factory=deque)   # (t, weight), long window
    verdict: Verdict = Verdict.OK
    reasons: list[str] = field(default_factory=list)


def _verdict(score: float, suspicious: float, block: float) -> Verdict:
    if score >= block:
        return Verdict.BLOCK
    if score >= suspicious:
        return Verdict.SUSPICIOUS
    return Verdict.OK


class RansomwareDetector:
    def __init__(self, config: DetectorConfig | None = None,
                 canaries: set[str] | None = None) -> None:
        self.cfg = config or DetectorConfig()
        self.cfg.validate()
        self.canaries = {str(PurePath(c)) for c in (canaries or set())}
        self._procs: dict[int, _ProcState] = defaultdict(_ProcState)

    def _weight(self, ev: FileEvent) -> tuple[float, bool, str | None]:
        """(weight, counts toward the long window, reason)."""
        touched = {str(PurePath(ev.path))}
        if ev.new_path:
            touched.add(str(PurePath(ev.new_path)))
        if touched & self.canaries:
            return self.cfg.w_canary, True, f"canary touched: {ev.path}"
        if ev.op == "write" and ev.became_encrypted:
            return self.cfg.w_encrypted_write, True, None
        if ev.op == "rename" and ev.new_path:
            ext = PurePath(ev.new_path).suffix.lower()
            if ext not in self.cfg.common_exts:
                return self.cfg.w_odd_rename, True, None
        if ev.op == "delete":
            return self.cfg.w_delete, False, None
        return 0.0, False, None

    def observe(self, ev: FileEvent) -> Verdict:
        st = self._procs[ev.pid]
        if st.verdict is Verdict.BLOCK:
            return st.verdict            # latched at the top: nothing more to count
        w, slow, reason = self._weight(ev)
        if reason:
            st.reasons.append(reason)
        if w > 0:
            st.events.append((ev.t, w))
            if slow:
                st.slow_events.append((ev.t, w))
        for q, span in ((st.events, self.cfg.window_s), (st.slow_events, self.cfg.long_window_s)):
            cutoff = ev.t - span
            while q and q[0][0] < cutoff:
                q.popleft()
        burst = sum(x for _, x in st.events)
        slow_score = sum(x for _, x in st.slow_events)
        fast_v = _verdict(burst, self.cfg.suspicious_score, self.cfg.block_score)
        slow_v = _verdict(slow_score, self.cfg.long_suspicious_score, self.cfg.long_block_score)
        new = fast_v if _RANK[fast_v] >= _RANK[slow_v] else slow_v
        if _RANK[new] > _RANK[st.verdict]:          # tighten-only latch
            st.verdict = new
            which = "window" if new == fast_v else "long window"
            st.reasons.append(f"{new.value} at t={ev.t:.2f}, {which} score "
                              f"{burst if which == 'window' else slow_score:.1f}")
        return st.verdict

    def verdict(self, pid: int) -> Verdict:
        return self._procs[pid].verdict if pid in self._procs else Verdict.OK

    def reasons(self, pid: int) -> list[str]:
        return list(self._procs[pid].reasons) if pid in self._procs else []

    def reset(self, pid: int) -> None:
        """Operator action only: clears a latched verdict for one process."""
        self._procs.pop(pid, None)
