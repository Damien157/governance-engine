"""hostguard: small, explainable host-defence algorithms (stdlib only)."""
from .entropy import chi_square_uniform, looks_encrypted, shannon_entropy
from .haven import HavenAlarmLog
from .integrity import BaselineTamperError, compare, load_baseline, save_baseline, snapshot
from .persistence import autostart_locations
from .ransomware import DetectorConfig, FileEvent, RansomwareDetector, Verdict
from .triage import TriageResult, triage_file

__version__ = "0.2.0"

__all__ = [
    "BaselineTamperError", "DetectorConfig", "FileEvent", "HavenAlarmLog", "RansomwareDetector",
    "TriageResult", "Verdict", "autostart_locations", "chi_square_uniform", "compare",
    "load_baseline", "looks_encrypted", "save_baseline", "shannon_entropy", "snapshot",
    "triage_file", "__version__",
]
