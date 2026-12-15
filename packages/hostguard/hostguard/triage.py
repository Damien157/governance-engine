"""Static triage of a single file: cheap red flags, no execution.

Every check returns a human-readable reason so an analyst can see *why*
a file scored as it did. This is a prioritisation aid, not a verdict on
whether a file is malware.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from .entropy import shannon_entropy

EXEC_EXTS = {".exe", ".dll", ".scr", ".com", ".pif", ".bat", ".cmd", ".ps1",
             ".vbs", ".js", ".jse", ".wsf", ".hta", ".msi", ".lnk", ".jar", ".sh",
             ".elf", ".so", ".dylib", ".app"}
DOC_EXTS = {".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".txt",
            ".jpg", ".jpeg", ".png", ".gif", ".mp3", ".mp4", ".zip", ".csv", ".rtf"}
EXEC_MAGIC = {b"MZ": "Windows PE", b"\x7fELF": "ELF",
              b"\xcf\xfa\xed\xfe": "Mach-O", b"\xfe\xed\xfa\xcf": "Mach-O",
              b"\xca\xfe\xba\xbe": "Mach-O universal / Java class"}
# Unicode controls used to disguise file names (e.g. "invoice\u202efdp.exe").
DECEPTIVE_CHARS = {"\u202e": "right-to-left override", "\u202d": "left-to-right override",
                   "\u200b": "zero-width space", "\u200e": "LRM", "\u200f": "RLM",
                   "\u2066": "LRI", "\u2067": "RLI", "\u2068": "FSI", "\u202a": "LRE",
                   "\u202b": "RLE"}
OFFICE_MACRO_MARKERS = (b"vbaProject.bin", b"VBA_PROJECT", b"AutoOpen", b"Document_Open",
                        b"Workbook_Open")
# Macro markers only mean something inside an Office container: an OLE
# compound file (.doc/.xls/.ppt) or an OOXML zip. Elsewhere (source code,
# notes, this file) they are just text.
OLE_MAGIC = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
ZIP_MAGIC = b"PK\x03\x04"


@dataclass
class TriageResult:
    path: str
    score: int = 0
    reasons: list[str] = field(default_factory=list)

    def flag(self, points: int, reason: str) -> None:
        self.score += points
        self.reasons.append(f"+{points} {reason}")


def triage_name(name: str, result: TriageResult) -> None:
    for ch, label in DECEPTIVE_CHARS.items():
        if ch in name:
            result.flag(5, f"file name contains hidden {label} character")
    parts = name.lower().split(".")
    if len(parts) >= 3:
        inner, outer = "." + parts[-2], "." + parts[-1]
        if inner in DOC_EXTS and outer in EXEC_EXTS:
            result.flag(5, f"double extension disguises executable ({inner}{outer})")
    stem = name.rsplit(".", 1)[0]
    if len(stem) - len(stem.rstrip(" ")) >= 5:
        result.flag(3, "long run of spaces before extension (hides real extension)")


def triage_bytes(name: str, head: bytes, result: TriageResult) -> None:
    ext = Path(name).suffix.lower()
    for magic, kind in EXEC_MAGIC.items():
        if head.startswith(magic):
            if ext not in EXEC_EXTS:
                result.flag(5, f"{kind} executable content behind '{ext or 'no'}' extension")
            if len(head) >= 4096 and shannon_entropy(head) > 7.2:
                result.flag(2, f"{kind} with very high entropy (likely packed/obfuscated)")
            break
    office = head.startswith(OLE_MAGIC) or head.startswith(ZIP_MAGIC)
    if office and any(m in head for m in OFFICE_MACRO_MARKERS):
        result.flag(3, "office document contains macro markers")


def triage_file(path: Path, head_bytes: int = 1 << 16) -> TriageResult:
    path = Path(path)
    result = TriageResult(str(path))
    triage_name(path.name, result)
    try:
        with open(path, "rb") as f:
            head = f.read(head_bytes)
    except OSError as e:
        result.flag(1, f"could not read file ({e.__class__.__name__}); not vouched for")
        return result
    triage_bytes(path.name, head, result)
    return result
