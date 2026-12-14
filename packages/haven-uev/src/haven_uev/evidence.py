"""Read-only, bounded-memory access to the engine's audit evidence.

The production DB is opened with SQLite's ``mode=ro`` and copied, with the
backup API (one consistent snapshot), into a private file in a temporary
directory. Nothing the verifier does can write to the evidence. (SQLite may
still create or update the ``-shm`` index next to a WAL-mode DB when any
reader opens it; it never changes the DB or the WAL.)

Rows are then streamed from that private copy in chain order: memory stays
roughly constant however long the chain is. ``ev.rows`` behaves like a
read-only sequence (len, iteration, ``rows[i]``, ``rows[-1]``) and
``ev.get(entry_id)`` looks a row up by id.

This module does not import the governance engine. The row format is
re-implemented from the documented schema.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import sqlite3
import tempfile
import weakref
from dataclasses import dataclass, field
from typing import Any, Dict, Iterator, List, Optional, Tuple

GENESIS_HASH = "0" * 64
CUTOVER_KEY = "hash_schema_cutover"

_ROW_COLUMNS = (
    "id", "timestamp", "decision", "result", "intent_envelope", "prev_hash",
    "entry_hash", "signature", "engine_version", "environment_id", "metadata",
    "policy_reasons", "hash_schema",
)


class EvidenceError(RuntimeError):
    """The evidence could not be read at all."""


_UNSET: Any = object()


class Row:
    """One audit row. intent / metadata / reasons are parsed on first use."""

    __slots__ = ("index", "raw", "_intent", "_metadata", "_reasons")

    def __init__(self, index: int, raw: Dict[str, Any], intent: Any = _UNSET,
                 metadata: Any = _UNSET, reasons: Any = _UNSET) -> None:
        self.index = index
        self.raw = raw
        self._intent, self._metadata, self._reasons = intent, metadata, reasons

    @property
    def intent(self) -> Optional[Any]:
        """Decoded intent, None if undecodable."""
        if self._intent is _UNSET:
            self._intent = _decode_intent(self.raw.get("intent_envelope"))
        return self._intent

    @property
    def metadata(self) -> Optional[Any]:
        """Parsed metadata JSON, None if unparseable."""
        if self._metadata is _UNSET:
            self._metadata = _json(self.raw.get("metadata"))
        return self._metadata

    @property
    def reasons(self) -> Optional[Any]:
        if self._reasons is _UNSET:
            self._reasons = _json(self.raw.get("policy_reasons"))
        return self._reasons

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

    def slim(self) -> "Row":
        """A copy keeping only what later cross-row checks need, so checks
        that must remember many rows don't hold full row bodies."""
        keep: Dict[str, Any] = {k: self.raw[k] for k in ("id", "timestamp", "decision", "result", "engine_version")
                if k in self.raw}
        return Row(self.index, keep, self.intent, self.metadata, None)

    def __repr__(self) -> str:
        return f"Row(index={self.index}, id={self.raw.get('id')!r})"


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


class RowSeq:
    """Chain-ordered rows, streamed from the private snapshot."""

    def __init__(self, ev: "Evidence") -> None:
        self._ev = ev

    def __len__(self) -> int:
        return self._ev.count

    def __bool__(self) -> bool:
        return self._ev.count > 0

    def __iter__(self) -> Iterator[Row]:
        return self._ev.iter_rows()

    def __getitem__(self, i: int) -> Row:
        if not isinstance(i, int):
            raise TypeError("rows supports integer indexes only")
        n = self._ev.count
        if i < 0:
            i += n
        if not 0 <= i < n:
            raise IndexError(i)
        rr = self._ev._conn.execute(self._ev._select + " WHERE o.idx = ?", (i,)).fetchone()
        return self._ev._row(rr)


@dataclass
class Evidence:
    source: str
    cutover: Optional[Dict[str, Any]]
    file_digests: Dict[str, str]
    _conn: sqlite3.Connection = field(repr=False)
    _tmp: Any = field(repr=False)
    count: int = 0
    _select: str = ""
    _has_schema: bool = True

    def __post_init__(self) -> None:
        self.rows = RowSeq(self)
        self._finalizer = weakref.finalize(self, Evidence._cleanup, self._conn, self._tmp)

    @staticmethod
    def _cleanup(conn: sqlite3.Connection, tmp: Any) -> None:
        try:
            conn.close()
        finally:
            tmp.cleanup()

    def close(self) -> None:
        self._finalizer()

    def __enter__(self) -> "Evidence":
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()

    def _row(self, rr: sqlite3.Row) -> Row:
        raw = {k: rr[k] for k in rr.keys() if k != "idx"}
        raw.setdefault("hash_schema", 1)
        return Row(rr["idx"], raw)

    def iter_rows(self, where: Optional[str] = None) -> Iterator[Row]:
        """Rows in chain order. ``where`` is a fixed SQL condition used only as
        a pre-filter: it must select a superset of the rows the caller needs,
        and the caller re-checks each row in Python."""
        sql = self._select + (f" WHERE {where}" if where else "") + " ORDER BY o.idx"
        cur = self._conn.execute(sql)
        while True:
            batch = cur.fetchmany(256)
            if not batch:
                return
            for rr in batch:
                yield self._row(rr)

    def get(self, entry_id: Any) -> Optional[Row]:
        if not isinstance(entry_id, str):
            return None
        rr = self._conn.execute(self._select + " WHERE o.id = ?", (entry_id,)).fetchone()
        return self._row(rr) if rr is not None else None

    def index_of(self, entry_id: Any) -> Optional[int]:
        if not isinstance(entry_id, str):
            return None
        r = self._conn.execute("SELECT idx FROM uev_rows WHERE id = ?", (entry_id,)).fetchone()
        return r[0] if r else None

    def first_index_with_schema(self, schema: int) -> int:
        """Index of the first row with this hash schema, or count if none."""
        if not self._has_schema:
            return 0 if schema == 1 and self.count else self.count
        r = self._conn.execute(
            "SELECT MIN(idx) FROM uev_rows WHERE hash_schema = ?", (schema,)).fetchone()
        return self.count if r[0] is None else r[0]

    def duplicate_hashes(self) -> List[Tuple[str, int, List[str]]]:
        """(hash, how many rows share it, up to 5 of their ids), at most 200
        hashes: bounded however many duplicates a hostile DB contains."""
        out = []
        for h, n in self._conn.execute(
                "SELECT entry_hash, COUNT(*) FROM uev_rows GROUP BY entry_hash "
                "HAVING COUNT(*) > 1 LIMIT 200").fetchall():
            ids = [r[0] for r in self._conn.execute(
                "SELECT id FROM uev_rows WHERE entry_hash = ? ORDER BY idx LIMIT 5", (h,))]
            out.append((h, n, ids))
        return out

    def by_id(self) -> Dict[str, Row]:
        """Every row in memory. For small evidence and tests only."""
        return {r.id: r for r in self.rows}

    def content_digest(self) -> str:
        """SHA-256 over every row's id and stored hash, in chain order: names
        exactly the evidence the report is about."""
        h = hashlib.sha256()
        cur = self._conn.execute(
            "SELECT id, entry_hash FROM uev_rows ORDER BY idx")
        for rid, eh in cur:
            h.update(f"{rid}\x00{eh}\n".encode())
        return h.hexdigest()


def snapshot(db_path: str, workdir: Optional[str] = None) -> Tuple[sqlite3.Connection, Any]:
    """A private on-disk copy of the DB, read through a read-only handle."""
    if not os.path.isfile(db_path):
        raise EvidenceError(f"no such evidence file: {db_path}")
    tmp = tempfile.TemporaryDirectory(prefix="haven-uev-", dir=workdir)
    copy = os.path.join(tmp.name, "snapshot.db")
    uri = "file:" + os.path.abspath(db_path).replace("?", "%3f").replace("#", "%23") + "?mode=ro"
    dst = None
    try:
        src = sqlite3.connect(uri, uri=True)
        dst = sqlite3.connect(copy)
        try:
            src.backup(dst)
        finally:
            src.close()
    except sqlite3.DatabaseError as exc:
        if dst is not None:
            dst.close()
        tmp.cleanup()
        raise EvidenceError(f"evidence is not a readable SQLite DB: {exc}") from None
    dst.row_factory = sqlite3.Row
    return dst, tmp


def load(db_path: str, workdir: Optional[str] = None) -> Evidence:
    """Snapshot the evidence. Use as a context manager (or call close()) to
    delete the private copy promptly; it is also removed when collected."""
    digests = {os.path.basename(db_path): _file_sha256(db_path) or ""}
    conn, tmp = snapshot(db_path, workdir)
    try:
        tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if "audit_log" not in tables:
            raise EvidenceError("evidence has no audit_log table")
        cols = {r[1] for r in conn.execute("PRAGMA table_info(audit_log)")}
        missing = set(_ROW_COLUMNS) - cols
        if missing - {"hash_schema"}:
            raise EvidenceError(f"audit_log lacks columns: {sorted(missing)}")
        present = [c for c in _ROW_COLUMNS if c in cols]
        # Rows copied once into chain order, so every pass is a sequential
        # read of the private copy (idx = position in the chain).
        collist = ", ".join(present)
        conn.execute("DROP TABLE IF EXISTS uev_rows")
        conn.execute(f"CREATE TABLE uev_rows (idx INTEGER PRIMARY KEY, {collist})")
        conn.execute(f"INSERT INTO uev_rows (idx, {collist}) SELECT ROW_NUMBER() OVER "
                     f"(ORDER BY timestamp ASC, rowid ASC) - 1, {collist} FROM audit_log")
        conn.execute("CREATE UNIQUE INDEX uev_rows_id ON uev_rows(id)")
        conn.commit()
        count = conn.execute("SELECT COUNT(*) FROM uev_rows").fetchone()[0]
        select = "SELECT idx, " + collist + " FROM uev_rows o"
        cutover = None
        if "audit_meta" in tables:
            c = conn.execute("SELECT value, signature FROM audit_meta WHERE key = ?",
                             (CUTOVER_KEY,)).fetchone()
            if c is not None:
                cutover = {"value": c["value"], "signature": c["signature"]}
    except BaseException:
        conn.close()
        tmp.cleanup()
        raise
    return Evidence(source=os.path.basename(db_path), cutover=cutover, file_digests=digests,
                    _conn=conn, _tmp=tmp, count=count, _select=select,
                    _has_schema="hash_schema" in cols)
