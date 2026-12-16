"""Main's off-box anchoring covers Haven's audit rows like any other row.

Haven rows (result=haven_gate / haven_lifecycle) sit in the stack's hash chain.
After an anchor is published, editing, deleting or rewriting a Haven row must
make main's verifier fail."""
from __future__ import annotations

import asyncio
import os
import shutil
import sqlite3
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
for p in reversed((ROOT / "src", ROOT, ROOT / "hais", ROOT / "imprint" / "src",
                   ROOT / "haven2" / "src", ROOT / "packages" / "haven-core" / "src")):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

import certified_governance_unified as cg  # noqa: E402
from haven_core import Assessment, Governor, IdentityAuthority, TrustStore  # noqa: E402
from haven_core.example_rules import example_ruleset  # noqa: E402

from governed_stack import GovernedStack  # noqa: E402
from governed_stack import audit_anchor as aa  # noqa: E402
from governed_stack.anchor_key import AnchorPublicKey, AnchorSigningKey  # noqa: E402
from governed_stack.key_providers import LocalPEMKeyProvider  # noqa: E402
from governed_stack.remote_signer import PublicKeyOnlyProvider  # noqa: E402
from tests.haven_gate_anchor_support import attach_test_anchor as attach_anchor  # noqa: E402

GOOD = Assessment(risk=0.01, legality=1.0, safety=1.0, confidence=1.0)
READ = {"action": "read_file", "payload": {"path": "notes.txt"}}


@pytest.fixture(scope="module")
def audit_key():
    return LocalPEMKeyProvider()


@pytest.fixture(scope="module")
def anchor_key():
    return AnchorSigningKey.generate()


class Clock:
    t = 1_800_000_000.0

    def __call__(self):
        self.t += 1.0
        return self.t


def _make_stack(db: Path, audit_key, with_haven: bool = True):
    ids = IdentityAuthority(b"k" * 32)
    trust = TrustStore()
    trust.set("agent-1", 1.0)
    gov = Governor(example_ruleset(), ids, lambda p, i: GOOD, trust=trust) if with_haven else None
    if gov is not None:
        attach_anchor(gov, db, cg.CryptoEngine(provider=audit_key))
    stack = GovernedStack(config={"db_path": str(db), "signing_key_path": str(db) + ".pem",
                                  "log_level": 40},
                          crypto=cg.CryptoEngine(provider=audit_key), haven_governor=gov)
    return stack, ids.issue("agent-1", "team-a")


def _run(db: Path, audit_key, *, with_haven: bool = True, n: int = 3) -> None:
    stack, cred = _make_stack(db, audit_key, with_haven)

    async def go():
        token = stack.issue_token("alice", "user")
        for i in range(n):
            await stack.govern(READ, token, haven={"credential": cred, "domain": "logistics",
                                                   "proposal_id": f"p{i}"} if with_haven else None)
        if with_haven:
            stack.haven.revoke("p0", "incident")

    asyncio.run(go())
    stack.engine.storage.close()


def _haven_rowids(db: Path):
    con = sqlite3.connect(db)
    try:
        return [r[0] for r in con.execute(
            "SELECT rowid FROM audit_log WHERE result IN ('haven_gate','haven_lifecycle') ORDER BY rowid")]
    finally:
        con.close()


def _verify(db: Path, sink, anchor_key, audit_key):
    return aa.verify_with_sink(str(db), sink, anchor_verifier=AnchorPublicKey(anchor_key.public_pem),
                               audit_verifier=PublicKeyOnlyProvider(audit_key.public_pem), chain_id="c1")


@pytest.fixture()
def anchored(tmp_path, audit_key, anchor_key):
    db = tmp_path / "audit.db"
    _run(db, audit_key)
    sink = aa.LocalAppendOnlyFileSink(str(tmp_path / "anchors.jsonl"))
    pub = aa.AnchorPublisher(str(db), sink, anchor_key, PublicKeyOnlyProvider(audit_key.public_pem),
                             chain_id="c1", clock=Clock())
    rec = pub.publish()
    assert rec is not None
    return db, sink


def test_haven_rows_are_in_the_anchored_chain(anchored, audit_key, anchor_key):
    db, sink = anchored
    assert len(_haven_rowids(db)) == 4          # 3 verdicts + 1 revoke
    res = _verify(db, sink, anchor_key, audit_key)
    assert res["valid"], res
    assert res["unanchored_rows"] == 0


def test_editing_a_haven_row_fails_verification(anchored, audit_key, anchor_key):
    db, sink = anchored
    rowid = _haven_rowids(db)[0]
    con = sqlite3.connect(db)
    con.execute("UPDATE audit_log SET decision = 'ALLOW', metadata = replace(metadata, 'BLOCK', 'ALLOW')"
                " WHERE rowid = ?", (rowid,))
    con.execute("UPDATE audit_log SET policy_reasons = '[]' WHERE rowid = ?", (rowid,))
    con.commit()
    con.close()
    res = _verify(db, sink, anchor_key, audit_key)
    assert not res["valid"], res


def test_deleting_haven_rows_fails_verification(anchored, audit_key, anchor_key):
    db, sink = anchored
    con = sqlite3.connect(db)
    con.execute("DELETE FROM audit_log WHERE result IN ('haven_gate','haven_lifecycle')")
    con.commit()
    con.close()
    res = _verify(db, sink, anchor_key, audit_key)
    assert not res["valid"], res


def test_rewritten_history_without_haven_rows_fails(anchored, tmp_path, audit_key, anchor_key):
    """The attacker re-runs the same traffic without Haven and re-signs with the
    local audit key: locally valid, but it no longer matches the anchor."""
    db, sink = anchored
    forged = tmp_path / "forged" / "audit.db"
    forged.parent.mkdir()
    _run(forged, audit_key, with_haven=False)
    st = cg.AuditStorage(str(forged), cg.CryptoEngine(provider=audit_key))
    assert st.verify_chain()["valid"]           # passes on its own
    st.close()
    for suf in ("", "-wal", "-shm", ".anchor"):
        if os.path.exists(str(db) + suf):
            os.remove(str(db) + suf)
    shutil.copy(forged, db)
    if os.path.exists(str(forged) + ".anchor"):
        shutil.copy(str(forged) + ".anchor", str(db) + ".anchor")
    res = _verify(db, sink, anchor_key, audit_key)
    assert not res["valid"], res
    assert any(r.startswith(("anchor_head_mismatch", "truncated_past_anchor")) for r in res["reasons"]), res
