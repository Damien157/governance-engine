"""Read-only loading of the engine's audit evidence.

The production DB is opened with SQLite's ``mode=ro`` and copied into memory
with the backup API, which reads one consistent snapshot. Every check then
runs on the in-memory copy: nothing the verifier does can write to the
evidence. (SQLite may still create or update the ``-shm`` index file next to
a WAL-mode DB when any reader opens it; it never changes the DB or the WAL.)

This module does not import the governance engine. The row format is
re-implemented from the documented schema, so the verifier doesn't trust the
engine's own code to read its own evidence.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import sqlite3
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

GENESIS_HASH = "0" * 64
CUTOVER_KEY = "hash_schema_cutover"

_ROW_COLUMNS = (
    "rowid", "id", "timestamp", "decision", "result", "intent_envelope", "prev_hash",
    "entry_hash", "signature", "engine_version", "environment_id", "metadata",
    "policy_reasons", "hash_schema",
)


class EvidenceError(RuntimeError):
    """The evidence could not be read at all."""


@dataclass
class Row:
    index: int
    raw: Dict[str, Any]
    intent: Optional[Any]       # decoded intent, None if undecodable
    metadata: Optional[Any]     # parsed metadata JSON, None if unparseable
    reasons: Optional[Any]      # parsed policy_reasons JSON

    @property
    def id(self) -> str:
        return self.raw["id"]

    @property
    def ts(self) -> Any:
        return self.raw["timestamp"]

    @property
    def decision(self) -> Any:
        return self.raw["decision"]

    def md(self) -> Dict[str, Any]:
        return self.metadata if isinstance(self.metadata, dict) else {}


@dataclass
class Evidence:
    source: str
    rows: List[Row]
    cutover: Optional[Dict[str, Any]]
    file_digests: Dict[str, str] = field(default_factory=dict)

    def by_id(self) -> Dict[str, Row]:
        return {r.id: r for r in self.rows}

    def content_digest(self) -> str:
        """SHA-256 over every row's id and stored hash, in chain order: names
        exactly the evidence the report is about."""
        h = hashlib.sha256()
        for r in self.rows:
            h.update(f"{r.id}\x00{r.raw['entry_hash']}\n".encode())
        return h.hexdigest()


def _json(text: Any) -> Optional[Any]:
    if not isinstance(text, str):
        return None
    try:
        return json.loads(text)
    except ValueError:
        return None


def _decode_intent(envelope_text: Any) -> Optional[Any]:
    env = _json(envelope_text)
    if not isinstance(env, dict) or not isinstance(env.get("data"), str):
        return None
    try:
        return json.loads(base64.b64decode(env["data"], validate=True).decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return None


def _file_sha256(path: str) -> Optional[str]:
    if not os.path.exists(path):
        return None
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def snapshot(db_path: str) -> sqlite3.Connection:
    """A private in-memory copy of the DB, read through a read-only handle."""
    if not os.path.isfile(db_path):
        raise EvidenceError(f"no such evidence file: {db_path}")
    uri = "file:" + os.path.abspath(db_path).replace("?", "%3f").replace("#", "%23") + "?mode=ro"
    src = sqlite3.connect(uri, uri=True)
    try:
        mem = sqlite3.connect(":memory:")
        src.backup(mem)
    except sqlite3.DatabaseError as exc:
        raise EvidenceError(f"evidence is not a readable SQLite DB: {exc}") from None
    finally:
        src.close()
    mem.row_factory = sqlite3.Row
    return mem


def load(db_path: str) -> Evidence:
    digests = {os.path.basename(db_path): _file_sha256(db_path) or ""}
    conn = snapshot(db_path)
    try:
        tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if "audit_log" not in tables:
            raise EvidenceError("evidence has no audit_log table")
        cols = {r[1] for r in conn.execute("PRAGMA table_info(audit_log)")}
        wanted = [c for c in _ROW_COLUMNS if c == "rowid" or c in cols]
        missing = set(_ROW_COLUMNS) - set(wanted)
        if missing - {"hash_schema"}:
            raise EvidenceError(f"audit_log lacks columns: {sorted(missing)}")
        select = ", ".join(wanted)
        raw_rows = conn.execute(
            f"SELECT {select} FROM audit_log ORDER BY timestamp ASC, rowid ASC"
        ).fetchall()
        rows: List[Row] = []
        for i, rr in enumerate(raw_rows):
            raw = {k: rr[k] for k in rr.keys()}
            raw.setdefault("hash_schema", 1)
            rows.append(Row(i, raw, _decode_intent(raw["intent_envelope"]),
                            _json(raw["metadata"]), _json(raw["policy_reasons"])))
        cutover = None
        if "audit_meta" in tables:
            c = conn.execute(
                "SELECT value, signature FROM audit_meta WHERE key = ?", (CUTOVER_KEY,)
            ).fetchone()
            if c is not None:
                cutover = {"value": c["value"], "signature": c["signature"]}
    finally:
        conn.close()
    return Evidence(source=os.path.basename(db_path), rows=rows, cutover=cutover,
                    file_digests=digests)
