"""File integrity monitoring with a tamper-evident (HMAC-signed) baseline.

A baseline an attacker can silently rewrite is worthless, so the saved
baseline carries an HMAC-SHA256 over its canonical JSON. Loading verifies
the tag first and fails closed (raises) on any mismatch, missing tag or
malformed file. Keep the key off the monitored host where you can.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import stat
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable


class BaselineTamperError(Exception):
    """Baseline file failed signature verification or could not be parsed."""


@dataclass(frozen=True)
class FileRecord:
    sha256: str
    size: int
    mode: int


@dataclass
class IntegrityReport:
    added: list[str] = field(default_factory=list)
    removed: list[str] = field(default_factory=list)
    modified: list[str] = field(default_factory=list)
    mode_changed: list[str] = field(default_factory=list)
    unreadable: list[str] = field(default_factory=list)

    @property
    def clean(self) -> bool:
        # Unreadable files count as not clean: we cannot vouch for them.
        return not (self.added or self.removed or self.modified
                    or self.mode_changed or self.unreadable)


def hash_file(path: Path, chunk: int = 1 << 20) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while block := f.read(chunk):
            h.update(block)
    return h.hexdigest()


def _iter_files(roots: Iterable[Path]) -> Iterable[Path]:
    for root in roots:
        root = Path(root)
        if root.is_file():
            yield root
            continue
        if not root.exists():
            continue
        for dirpath, _dirs, files in os.walk(root, followlinks=False):
            for name in files:
                p = Path(dirpath) / name
                if p.is_symlink():
                    continue  # never follow links out of the monitored tree
                yield p


def snapshot(roots: Iterable[Path]) -> tuple[dict[str, FileRecord], list[str]]:
    records: dict[str, FileRecord] = {}
    unreadable: list[str] = []
    for p in _iter_files(roots):
        try:
            st = p.stat()
            records[str(p)] = FileRecord(hash_file(p), st.st_size, stat.S_IMODE(st.st_mode))
        except OSError:
            unreadable.append(str(p))
    return records, unreadable


def compare(baseline: dict[str, FileRecord], current: dict[str, FileRecord],
            unreadable: list[str] | None = None) -> IntegrityReport:
    r = IntegrityReport(unreadable=sorted(unreadable or []))
    unreadable_set = set(r.unreadable)
    for path in sorted(current.keys() - baseline.keys()):
        r.added.append(path)
    for path in sorted(baseline.keys() - current.keys()):
        if path not in unreadable_set:
            r.removed.append(path)
    for path in sorted(baseline.keys() & current.keys()):
        old, new = baseline[path], current[path]
        if old.sha256 != new.sha256 or old.size != new.size:
            r.modified.append(path)
        if old.mode != new.mode:
            r.mode_changed.append(path)
    return r


def _canonical(records: dict[str, FileRecord]) -> bytes:
    body = {p: [r.sha256, r.size, r.mode] for p, r in sorted(records.items())}
    return json.dumps(body, sort_keys=True, separators=(",", ":")).encode()


def save_baseline(records: dict[str, FileRecord], path: Path, key: bytes) -> None:
    if not key:
        raise ValueError("an HMAC key is required; refusing to write an unsigned baseline")
    payload = _canonical(records)
    tag = hmac.new(key, payload, hashlib.sha256).hexdigest()
    doc = {"version": 1, "hmac_sha256": tag, "records": json.loads(payload)}
    tmp = Path(path).with_suffix(".tmp")
    tmp.write_text(json.dumps(doc, indent=1))
    os.replace(tmp, path)  # atomic: no half-written baseline on crash


def load_baseline(path: Path, key: bytes) -> dict[str, FileRecord]:
    if not key:
        raise ValueError("an HMAC key is required to verify the baseline")
    try:
        doc = json.loads(Path(path).read_text())
        tag = doc["hmac_sha256"]
        raw = doc["records"]
        records = {p: FileRecord(str(v[0]), int(v[1]), int(v[2])) for p, v in raw.items()}
    except (OSError, ValueError, KeyError, TypeError, IndexError) as e:
        raise BaselineTamperError(f"baseline unreadable or malformed: {e}") from e
    expected = hmac.new(key, _canonical(records), hashlib.sha256).hexdigest()
    if not isinstance(tag, str) or not hmac.compare_digest(tag, expected):
        raise BaselineTamperError("baseline signature mismatch: file was altered or wrong key")
    return records
