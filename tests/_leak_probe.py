"""Shared leak probe for crafted-exception tests (not a test module).

``CRAFTED`` carries a secret marker, a newline, a JSON/log-injection attempt
and a trailing JSON-breaking fragment. ``fragments()`` lists every piece that
must never be found, in raw, JSON-escaped and repr-escaped form.
"""
from __future__ import annotations

import base64
import io
import json
import logging
from typing import Iterable, List

MARKER = "SECRET-MARKER-36"
CRAFTED = MARKER + '\n{"decision": "ALLOW", "injected": true}\r\n"},{"x":"'
AFTER_NEWLINE = CRAFTED.split("\n", 1)[1]
PIECES = (MARKER, '"injected"', AFTER_NEWLINE, '"},{"x":"', CRAFTED)


def fragments(pieces: Iterable[str] = PIECES) -> List[str]:
    out: List[str] = []
    for p in pieces:
        for v in (p, json.dumps(p)[1:-1], repr(p)[1:-1], json.dumps(json.dumps(p)[1:-1])[1:-1]):
            if v and v not in out:
                out.append(v)
    return out


class RootLogCapture:
    """Capture EVERY logger at DEBUG (root + all named loggers, incl. engine and
    storage), with tracebacks rendered, for the life of the test."""

    def __init__(self) -> None:
        self.buf = io.StringIO()
        self.handler = logging.StreamHandler(self.buf)
        self.handler.setLevel(logging.DEBUG)
        self.handler.setFormatter(logging.Formatter("%(name)s %(levelname)s %(message)s"))
        self._saved: list = []

    def start(self) -> "RootLogCapture":
        root = logging.getLogger()
        self._saved.append((root, root.level, root.disabled, root.propagate))
        root.addHandler(self.handler)
        root.setLevel(logging.DEBUG)
        self.reopen()
        return self

    def reopen(self) -> None:
        """Re-enable loggers created/levelled since start (e.g. by a stack's config)."""
        for name, lg in list(logging.root.manager.loggerDict.items()):
            if isinstance(lg, logging.Logger):
                self._saved.append((lg, lg.level, lg.disabled, lg.propagate))
                lg.setLevel(logging.DEBUG)
                lg.disabled = False
                lg.propagate = True

    def stop(self) -> None:
        logging.getLogger().removeHandler(self.handler)
        for lg, level, disabled, propagate in reversed(self._saved):
            lg.setLevel(level)
            lg.disabled = disabled
            lg.propagate = propagate

    def text(self) -> str:
        self.handler.flush()
        return self.buf.getvalue()


def db_text(conn) -> str:
    """Every column of every row of every table, plus decoded signed envelopes."""
    parts: List[str] = []
    cur = conn.cursor()
    cur.execute("SELECT name FROM sqlite_master WHERE type='table'")
    for (table,) in cur.fetchall():
        cur.execute(f"SELECT * FROM {table}")
        for row in cur.fetchall():
            for col in row:
                parts.append(str(col))
                if isinstance(col, str) and '"data"' in col:
                    try:
                        parts.append(base64.b64decode(json.loads(col)["data"]).decode("utf-8", "replace"))
                    except Exception:
                        pass
    return "\n".join(parts)


def assert_no_fragments(tc, blob: str, where: str) -> None:
    for frag in fragments():
        tc.assertNotIn(frag, blob, f"crafted fragment {frag!r} leaked into {where}")
