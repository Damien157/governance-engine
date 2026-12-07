"""Lifecycle stores: where a Governor keeps proposal state between restarts.

The signed audit chain (GovernedStack's, when used through the Haven gate) is
the evidence. The store is for availability: a restart must not forget which
proposal ids were used, which were revoked, or what is awaiting approval.

SqliteLifecycleStore MACs every row with a key. A row that fails its MAC, or
does not parse, stops the Governor from starting (fail closed) rather than
being skipped.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import sqlite3
import threading
from typing import Any, Dict, Optional


class StoreError(RuntimeError):
    """The lifecycle store is unreadable, tampered with, or failed to write."""


class LifecycleStore:
    """Interface. Records are plain JSON-able dicts keyed by proposal id."""

    def load_all(self) -> Dict[str, Dict[str, Any]]:
        raise NotImplementedError

    def save(self, proposal_id: str, record: Dict[str, Any]) -> None:
        raise NotImplementedError


class MemoryLifecycleStore(LifecycleStore):
    """Default: in-process only. A restart forgets everything."""

    def __init__(self) -> None:
        self._rows: Dict[str, str] = {}
        self._lock = threading.Lock()

    def load_all(self) -> Dict[str, Dict[str, Any]]:
        with self._lock:
            return {k: json.loads(v) for k, v in self._rows.items()}

    def save(self, proposal_id: str, record: Dict[str, Any]) -> None:
        text = json.dumps(record, sort_keys=True, separators=(",", ":"), allow_nan=False)
        with self._lock:
            self._rows[proposal_id] = text


def _acquire_writer_lock(path: str):
    """Exclusive, non-blocking flock on ``path``; StoreError if another store holds it."""
    import fcntl
    f = open(path, "a+b")
    try:
        fcntl.flock(f.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError as exc:
        f.close()
        raise StoreError("lifecycle store is already open by another writer") from exc
    return f


class SqliteLifecycleStore(LifecycleStore):
    """SQLite file, one row per proposal, each row HMAC-SHA256 under ``key``."""

    def __init__(self, path: str, key: bytes) -> None:
        if not isinstance(key, (bytes, bytearray)) or len(key) < 32:
            raise ValueError("key must be at least 32 bytes")
        self._key = bytes(key)
        self._lock = threading.Lock()
        # Single writer. Each Governor keeps its own in-memory view, so a second
        # Governor on the same file would not see the first one's revocations or
        # used ids and would overwrite their rows (last writer wins).
        self._lockfile = _acquire_writer_lock(str(path) + ".lock")
        try:
            self._con = sqlite3.connect(path, check_same_thread=False, isolation_level=None)
            self._con.execute("PRAGMA journal_mode=WAL")
            self._con.execute("PRAGMA synchronous=FULL")
            self._con.execute(
                "CREATE TABLE IF NOT EXISTS haven_lifecycle ("
                " proposal_id TEXT PRIMARY KEY, data TEXT NOT NULL, mac TEXT NOT NULL)")
        except sqlite3.Error as exc:
            self._lockfile.close()
            raise StoreError(f"cannot open lifecycle store: {type(exc).__name__}") from exc

    def _mac(self, proposal_id: str, data: str) -> str:
        msg = json.dumps([proposal_id, data], separators=(",", ":")).encode()
        return hmac.new(self._key, msg, hashlib.sha256).hexdigest()

    def load_all(self) -> Dict[str, Dict[str, Any]]:
        with self._lock:
            try:
                rows = self._con.execute("SELECT proposal_id, data, mac FROM haven_lifecycle").fetchall()
            except sqlite3.Error as exc:
                raise StoreError(f"cannot read lifecycle store: {type(exc).__name__}") from exc
        out: Dict[str, Dict[str, Any]] = {}
        for pid, data, mac in rows:
            if not (isinstance(pid, str) and isinstance(data, str) and isinstance(mac, str)
                    and hmac.compare_digest(self._mac(pid, data), mac)):
                raise StoreError(f"lifecycle row failed its MAC: {pid!r}")
            try:
                rec = json.loads(data)
            except ValueError as exc:
                raise StoreError(f"lifecycle row does not parse: {pid!r}") from exc
            if not isinstance(rec, dict):
                raise StoreError(f"lifecycle row is not an object: {pid!r}")
            out[pid] = rec
        return out

    def save(self, proposal_id: str, record: Dict[str, Any]) -> None:
        data = json.dumps(record, sort_keys=True, separators=(",", ":"), allow_nan=False)
        mac = self._mac(proposal_id, data)
        with self._lock:
            try:
                self._con.execute(
                    "INSERT INTO haven_lifecycle (proposal_id, data, mac) VALUES (?, ?, ?) "
                    "ON CONFLICT(proposal_id) DO UPDATE SET data = excluded.data, mac = excluded.mac",
                    (proposal_id, data, mac))
            except sqlite3.Error as exc:
                raise StoreError(f"cannot write lifecycle store: {type(exc).__name__}") from exc

    def close(self) -> None:
        with self._lock:
            try:
                self._con.close()
            except Exception:
                pass
            try:
                self._lockfile.close()      # releases the writer lock
            except Exception:
                pass


def open_store(store: Optional[LifecycleStore]) -> LifecycleStore:
    if store is None:
        return MemoryLifecycleStore()
    if not isinstance(store, LifecycleStore):
        raise ValueError("store must be a LifecycleStore")
    return store
