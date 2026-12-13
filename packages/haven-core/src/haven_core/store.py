"""Lifecycle stores: where a Governor keeps proposal state between restarts.

The signed audit chain (GovernedStack's, when used through the Haven gate) is
the evidence. The store is for availability: a restart must not forget which
proposal ids were used, which were revoked, or what is awaiting approval.

SqliteLifecycleStore MACs every row with a key. A row that fails its MAC, or
does not parse, stops the Governor from starting (fail closed) rather than
being skipped. A signed head row binds the whole row set (a digest), a
generation counter that every save increments, a random store id, and a
clean-shutdown flag. Deleting, adding or swapping in an older copy of a
single row breaks the digest and stops start-up.

Limitation: replacing the WHOLE file with an older, validly signed copy
cannot be detected by the store alone, because nothing in the file can know
it is old. That needs a record kept somewhere else. Inside GovernedStack the
Haven gate logs the store id and generation with every lifecycle row in the
signed audit chain and, at start-up, replays revocations and used ids from
the verified chain and refuses a store whose generation is behind it (see
haven_gate.py and Governor.replay_chain). A standalone Governor has no such
record: a whole-file rollback brings back revoked ids and frees used ids.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import sqlite3
import threading
from typing import Any, Dict, Optional


class StoreError(RuntimeError):
    """The lifecycle store is unreadable, tampered with, or failed to write."""


class LifecycleStore:
    """Interface. Records are plain JSON-able dicts keyed by proposal id.

    ``clean_start`` must be True only if the store can prove the previous
    writer shut down cleanly with every change saved. The default is False:
    a store that cannot prove that makes the Governor drop pending work on
    restart (fail closed). ``taint()`` tells the store a change was lost, so
    it must not report a clean shutdown next time.
    """

    clean_start: bool = False
    durable: bool = False          # True only if state survives a restart
    store_id: Optional[str] = None
    generation: int = 0

    def taint(self) -> None:
        pass

    def load_all(self) -> Dict[str, Dict[str, Any]]:
        raise NotImplementedError

    def save(self, proposal_id: str, record: Dict[str, Any]) -> None:
        raise NotImplementedError


class MemoryLifecycleStore(LifecycleStore):
    """Default: in-process only. A restart forgets everything."""

    clean_start = True        # nothing survives a restart, so nothing can come back

    def __init__(self) -> None:
        self._rows: Dict[str, str] = {}
        self._lock = threading.Lock()
        self.generation = 0

    def load_all(self) -> Dict[str, Dict[str, Any]]:
        with self._lock:
            return {k: json.loads(v) for k, v in self._rows.items()}

    def save(self, proposal_id: str, record: Dict[str, Any]) -> None:
        text = json.dumps(record, sort_keys=True, separators=(",", ":"), allow_nan=False)
        with self._lock:
            self._rows[proposal_id] = text
            self.generation += 1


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
            self._con.execute(
                "CREATE TABLE IF NOT EXISTS haven_meta ("
                " k TEXT PRIMARY KEY, data TEXT NOT NULL, mac TEXT NOT NULL)")
        except sqlite3.Error as exc:
            self._lockfile.close()
            raise StoreError(f"cannot open lifecycle store: {type(exc).__name__}") from exc
        # clean_start is decided by load_all(), from the signed head row the
        # previous writer left. Until then, assume the worst.
        self.clean_start = False
        self.durable = True
        self.store_id: Optional[str] = None
        self.generation = 0
        self._row_hashes: Dict[str, str] = {}
        self._loaded = False
        self._tainted = False

    def taint(self) -> None:
        self._tainted = True

    def _meta_mac(self, data: str) -> str:
        # Three elements, so a head MAC can never equal a row MAC ([id, data]).
        msg = json.dumps(["haven-meta-1", "head", data], separators=(",", ":")).encode()
        return hmac.new(self._key, msg, hashlib.sha256).hexdigest()

    def _read_head(self) -> Optional[Dict[str, Any]]:
        row = self._con.execute("SELECT data, mac FROM haven_meta WHERE k = 'head'").fetchone()
        if row is None:
            return None
        data, mac = row
        if not (isinstance(data, str) and isinstance(mac, str)
                and hmac.compare_digest(self._meta_mac(data), mac)):
            raise StoreError("lifecycle store head failed its MAC")
        try:
            head = json.loads(data)
        except ValueError as exc:
            raise StoreError("lifecycle store head does not parse") from exc
        if not (isinstance(head, dict) and type(head.get("clean")) is bool
                and type(head.get("store_id")) is str and len(head["store_id"]) == 32
                and type(head.get("gen")) is int and head["gen"] >= 0
                and type(head.get("digest")) is str):
            raise StoreError("lifecycle store head is malformed")
        return head

    @staticmethod
    def _row_hash(proposal_id: str, data: str) -> str:
        return hashlib.sha256(json.dumps([proposal_id, data], separators=(",", ":")).encode()).hexdigest()

    @staticmethod
    def _digest(row_hashes: Dict[str, str]) -> str:
        return hashlib.sha256(json.dumps(sorted(row_hashes.items()), separators=(",", ":")).encode()).hexdigest()

    def _head(self, *, clean: bool, gen: int, row_hashes: Dict[str, str]) -> Dict[str, Any]:
        return {"clean": clean, "store_id": self.store_id, "gen": gen,
                "digest": self._digest(row_hashes)}

    def _head_sql(self, head: Dict[str, Any]):
        data = json.dumps(head, sort_keys=True, separators=(",", ":"))
        return ("INSERT INTO haven_meta (k, data, mac) VALUES ('head', ?, ?) "
                "ON CONFLICT(k) DO UPDATE SET data = excluded.data, mac = excluded.mac",
                (data, self._meta_mac(data)))

    def _mac(self, proposal_id: str, data: str) -> str:
        msg = json.dumps([proposal_id, data], separators=(",", ":")).encode()
        return hmac.new(self._key, msg, hashlib.sha256).hexdigest()

    def load_all(self) -> Dict[str, Dict[str, Any]]:
        """Verify and return every row, then mark the store open (not clean).

        ``clean_start`` is True only if the head row says the last writer
        closed cleanly with nothing lost. A crash, a failed save, or a store
        with rows but no head all give clean_start False."""
        with self._lock:
            return self._load_locked()

    def _load_locked(self) -> Dict[str, Dict[str, Any]]:
        try:
            rows = self._con.execute("SELECT proposal_id, data, mac FROM haven_lifecycle").fetchall()
            head = self._read_head()
        except sqlite3.Error as exc:
            raise StoreError(f"cannot read lifecycle store: {type(exc).__name__}") from exc
        if head is None and rows:
            raise StoreError("lifecycle store has rows but no signed head")
        out: Dict[str, Dict[str, Any]] = {}
        hashes: Dict[str, str] = {}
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
            hashes[pid] = self._row_hash(pid, data)
        if head is None:                      # brand-new store
            self.store_id, gen, clean = secrets.token_hex(16), 0, True
        else:
            if not hmac.compare_digest(self._digest(hashes), head["digest"]):
                # A row was added, deleted, or swapped for an older signed copy.
                raise StoreError("lifecycle rows do not match the signed store head")
            self.store_id, gen, clean = head["store_id"], head["gen"], head["clean"] is True
        try:
            self._con.execute(*self._head_sql(self._head(clean=False, gen=gen, row_hashes=hashes)))
        except sqlite3.Error as exc:
            raise StoreError(f"cannot mark lifecycle store open: {type(exc).__name__}") from exc
        self.generation, self._row_hashes = gen, hashes
        self.clean_start = clean
        self._loaded = True
        return out

    def save(self, proposal_id: str, record: Dict[str, Any]) -> None:
        data = json.dumps(record, sort_keys=True, separators=(",", ":"), allow_nan=False)
        mac = self._mac(proposal_id, data)
        with self._lock:
            if not self._loaded:
                self._load_locked()           # the head must be verified before it is advanced
            hashes = dict(self._row_hashes)
            hashes[proposal_id] = self._row_hash(proposal_id, data)
            gen = self.generation + 1
            try:
                # Row and head commit together or not at all.
                self._con.execute("BEGIN IMMEDIATE")
                try:
                    self._con.execute(
                        "INSERT INTO haven_lifecycle (proposal_id, data, mac) VALUES (?, ?, ?) "
                        "ON CONFLICT(proposal_id) DO UPDATE SET data = excluded.data, mac = excluded.mac",
                        (proposal_id, data, mac))
                    self._con.execute(*self._head_sql(self._head(clean=False, gen=gen, row_hashes=hashes)))
                    self._con.execute("COMMIT")
                except BaseException:
                    try:
                        self._con.execute("ROLLBACK")
                    except Exception:
                        pass
                    raise
            except sqlite3.Error as exc:
                self._tainted = True
                raise StoreError(f"cannot write lifecycle store: {type(exc).__name__}") from exc
            self.generation, self._row_hashes = gen, hashes

    def close(self) -> None:
        """Release the store. Marks a clean shutdown only if nothing was lost."""
        with self._lock:
            if self._loaded and not self._tainted:
                try:
                    self._con.execute(*self._head_sql(
                        self._head(clean=True, gen=self.generation, row_hashes=self._row_hashes)))
                except Exception:
                    pass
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
