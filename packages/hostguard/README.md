# hostguard

Small, explainable host-defence algorithms. Standard library only, Python 3.10+.

- `integrity`: file-integrity baseline signed with HMAC-SHA256; a tampered, unsigned or unreadable baseline fails closed. Unreadable files make a check not clean.
- `ransomware`: per-process detector with two windows. A 10-second window catches bursts (encrypted writes, odd renames, deletes); a one-hour window catches low-and-slow encryption (encrypted writes and odd renames only, so ordinary deletes cannot trip it). Canary files trip it at once. Once tripped it stays tripped until an operator resets it. Settings that would disable detection (zero, negative, NaN, inverted thresholds) are refused.
- `triage`: static red flags (double extensions, hidden Unicode controls in names, executables behind document extensions, packed executables, macros inside Office containers).
- `persistence`: autostart locations for Linux, macOS and Windows (not Windows registry Run keys).
- `haven`: `HavenAlarmLog` writes alarms as signed rows in Haven's audit log (REVIEW or BLOCK, never ALLOW; each escalation once; operator resets recorded; a failed write raises). Duck-typed: hostguard never imports the engine.
- `cli`: `hostguard baseline|check|triage`. Key from the `HOSTGUARD_KEY` env var (16+ chars), never an argument. Exit 0 clean, 1 findings, 2 error or tampered baseline (treat 2 as an alarm).

## Haven

```python
from hostguard import HavenAlarmLog, RansomwareDetector
log = HavenAlarmLog(engine.storage, host="laptop-1")
det = RansomwareDetector(canaries={"/home/u/Documents/~$canary.docx"})
verdict = log.observe(det, event)          # logs REVIEW / BLOCK escalations
log.integrity(report, "baseline.json")     # logs findings
log.tamper(err, "baseline.json")           # BLOCK-level alarm
```

Rows carry `result="hostguard"` and `metadata.hostguard` (kind, host, verdict, reasons). They sit in the same hash chain as the engine's decisions, so anchoring and haven-uev cover them; decision replay counts them as not replayable.

## Known limits

- Encryption slower than the long window's rate (default under 20 files an hour) is not caught; a test pins this.
- Nothing feeds the detector live file events yet; that needs inotify, fanotify or ETW.
- The HMAC key for baselines should live off the monitored host.
- Not externally reviewed.

## Changes

- 0.2.0: one-hour window for low-and-slow ransomware; config validation; bounded memory once latched; Haven audit-log adapter.
- 0.1.1: macro markers only count inside Office containers (OLE or OOXML zip).
- 0.1.0: first version.

Tests: `pip install -e ".[dev]" && pytest`
