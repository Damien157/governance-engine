"""Off-box anchoring of the govkit commitment chain, on the REAL engine and the
repo's own anchoring framework (sinks, sequence checks, Rekor receipts).

Needs the governance-engine repo: set GOVERNANCE_ENGINE_ROOT or place this
inside the repo. Rekor is the repo's FakeRekor test double (no network).
"""
import asyncio
import json
import logging
import os
import sqlite3
import sys
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
ROOT = Path(os.environ["GOVERNANCE_ENGINE_ROOT"]) if os.environ.get("GOVERNANCE_ENGINE_ROOT") else next(
    (p for p in [HERE, *HERE.parents] if (p / "certified_governance_unified.py").exists()), None)
if ROOT is None:
    pytest.skip("governance-engine repo not found (set GOVERNANCE_ENGINE_ROOT)", allow_module_level=True)
for p in (ROOT, ROOT / "src", ROOT / "tests", HERE.parent):
    sys.path.insert(0, str(p))

from governed_stack import audit_anchor as aa  # noqa: E402
from governed_stack.anchor_key import AnchorSigningKey  # noqa: E402
from governed_stack.rekor_anchor import RekorClient  # noqa: E402
import test_audit_anchor_rekor as R  # noqa: E402  (FakeRekor)

from govkit import security as S  # noqa: E402
from govkit import ledger as L  # noqa: E402

logging.disable(logging.WARNING)
S.warm_up()


def run(c):
    return asyncio.run(c)


@pytest.fixture(scope="module")
def anchor_key():
    return AnchorSigningKey.generate()


def make(tmp_path):
    eng = L.ZKEnhancedGovernanceEngine({"db_path": str(tmp_path / "g.db"),
                                        "signing_key_path": str(tmp_path / "k.pem")})
    return eng, eng.security.generate_token("alice", "user")


def act(eng, tok, n, start=0):
    async def go():
        for i in range(start, start + n):
            await eng.execute_governed_action({"action": "query", "payload": {"text": f"q{i}"}}, tok)
    run(go())


def delete_newest(eng, k=1):
    c = eng.storage.conn
    c.execute("DROP INDEX IF EXISTS idx_govkit_commit_prev")
    c.execute("DELETE FROM govkit_risk_commitments WHERE seq IN "
              "(SELECT seq FROM govkit_risk_commitments ORDER BY seq DESC LIMIT ?)", (k,))
    c.commit()


def test_publish_verify_and_unanchored_tail(tmp_path, anchor_key):
    eng, tok = make(tmp_path)
    act(eng, tok, 3)
    anc = eng.commitment_anchor(aa.LocalAppendOnlyFileSink(str(tmp_path / "a.jsonl")), anchor_key)
    rec = anc.publish()
    assert rec["row_count"] == 3 and rec["chain_id"] == "govkit_risk_commitments:g.db"
    assert anc.publish() is None                      # head already anchored
    assert anc.verify()["valid"]
    act(eng, tok, 2, start=3)
    out = anc.verify()
    assert not out["valid"] and "unanchored_rows:2>0" in out["reasons"]
    assert anc.verify(max_unanchored_rows=2)["valid"]
    anc.publish()
    assert anc.verify()["valid"]


def test_deleting_newest_commitments_is_caught(tmp_path, anchor_key):
    eng, tok = make(tmp_path)
    act(eng, tok, 4)
    anc = eng.commitment_anchor(aa.LocalAppendOnlyFileSink(str(tmp_path / "a.jsonl")), anchor_key)
    anc.publish()
    delete_newest(eng, 1)
    assert eng.verify_commitment_chain()["valid"]     # the chain alone can't tell
    out = anc.verify()
    assert not out["valid"] and any(r.startswith("truncated_past_anchor") for r in out["reasons"])
    with pytest.raises(aa.AnchorRefused, match="diverges"):
        anc.publish()                                 # can't "heal" by re-anchoring


def test_rewritten_history_with_the_engine_key_is_caught(tmp_path, anchor_key):
    """An attacker holding the engine key rebuilds the whole chain (valid
    signatures, valid links, same length). Only the off-box anchor notices."""
    eng, tok = make(tmp_path)
    act(eng, tok, 3)
    anc = eng.commitment_anchor(aa.LocalAppendOnlyFileSink(str(tmp_path / "a.jsonl")), anchor_key)
    anc.publish()
    entries = [json.loads(b)["entry_id"] for (b,) in eng.storage.conn.execute(
        "SELECT body FROM govkit_risk_commitments ORDER BY seq")]
    eng.storage.conn.execute("DELETE FROM govkit_risk_commitments")
    eng.storage.conn.commit()
    for e in entries:
        eng.commitments.create(e, 0.0)                # "everything was zero risk"
    assert eng.verify_commitment_chain()["valid"]     # locally perfect
    out = anc.verify()
    assert not out["valid"] and any(r.startswith("anchor_head_mismatch") for r in out["reasons"])


def test_unreadable_sink_fails_closed(tmp_path, anchor_key):
    class Down(aa.AnchorSink):
        def publish(self, record):
            raise OSError("down")

        def read_all(self):
            raise OSError("down")
    eng, tok = make(tmp_path)
    act(eng, tok, 1)
    out = eng.commitment_anchor(Down(), anchor_key).verify()
    assert not out["valid"] and out["reasons"] == ["anchor_store_unreachable:OSError"]


def test_no_anchors_is_never_valid(tmp_path, anchor_key):
    eng, tok = make(tmp_path)
    act(eng, tok, 1)
    out = eng.commitment_anchor(aa.LocalAppendOnlyFileSink(str(tmp_path / "a.jsonl")), anchor_key).verify()
    assert not out["valid"] and "missing_anchors:0<1" in out["reasons"]


def test_shares_a_sink_with_other_chains_without_mixing(tmp_path, anchor_key):
    """Audit-log anchors (another chain_id) in the same sink are ignored."""
    eng, tok = make(tmp_path)
    act(eng, tok, 2)
    sink = aa.LocalAppendOnlyFileSink(str(tmp_path / "a.jsonl"))
    other = eng.commitment_anchor(sink, anchor_key, chain_id="g.db")  # stands in for the audit chain
    other.publish()
    anc = eng.commitment_anchor(sink, anchor_key)
    anc.publish()
    assert anc.verify()["valid"] and anc.verify()["anchors_checked"] == 1


def test_anchor_key_separation(tmp_path, anchor_key):
    eng, tok = make(tmp_path)
    with pytest.raises(aa.AnchorRefused, match="other_anchor_key"):
        eng.commitment_anchor(aa.LocalAppendOnlyFileSink(str(tmp_path / "a.jsonl")), anchor_key,
                              other_anchor_pems=[anchor_key.public_pem])


def test_tampered_anchor_record_is_rejected(tmp_path, anchor_key):
    eng, tok = make(tmp_path)
    act(eng, tok, 2)
    path = tmp_path / "a.jsonl"
    anc = eng.commitment_anchor(aa.LocalAppendOnlyFileSink(str(path)), anchor_key)
    anc.publish()
    rec = json.loads(path.read_text().splitlines()[0])
    rec["row_count"] = 1
    path.write_text(json.dumps(rec) + "\n")
    out = anc.verify()
    assert not out["valid"] and any(r.startswith("anchor_bad_signature") for r in out["reasons"])


def test_rekor_receipts_and_fresh_rollback_check(tmp_path, anchor_key):
    rekor = R.FakeRekor()
    client = RekorClient("https://rekor.test", opener=rekor)
    eng, tok = make(tmp_path)
    sink = aa.RekorAnchorSink(client, str(tmp_path / "receipts"), anchor_key, rekor.pub_pem)
    anc = eng.commitment_anchor(sink, anchor_key)
    act(eng, tok, 2)
    anc.publish()
    act(eng, tok, 2, start=2)
    anc.publish()
    check = aa.RekorCheck(rekor_public_pem=rekor.pub_pem, reference_source=client)
    out = anc.verify(rekor=check)
    assert out["valid"], out["reasons"]
    assert out["rollback_check"] == "fresh_reference" and out["anchors_checked"] == 2

    # Roll the host back to the first anchor: DB tail and newest receipt deleted.
    delete_newest(eng, 2)
    newest = sorted((tmp_path / "receipts").iterdir())[-1]
    newest.unlink()
    out = anc.verify(rekor=check)
    assert not out["valid"]
    assert any(r.startswith("rollback:rekor_reference_ahead") for r in out["reasons"]), out["reasons"]


@pytest.mark.parametrize("tamper", [
    "UPDATE govkit_risk_commitments SET opening_r = opening_r + 1 WHERE seq = (SELECT MIN(seq) FROM govkit_risk_commitments)",
    "UPDATE govkit_risk_commitments SET signature = substr(signature, 1, 8) || '00' || substr(signature, 11) "
    "WHERE seq = (SELECT MAX(seq) FROM govkit_risk_commitments)",
])
@pytest.mark.parametrize("heartbeat", [False, True])
def test_publish_refuses_an_invalid_local_chain(tmp_path, anchor_key, tamper, heartbeat):
    """With no earlier anchors the only thing standing between a corrupt chain and an
    off-box anchor is publish()'s own local verification. A bad chain must never be anchored."""
    eng, tok = make(tmp_path)
    act(eng, tok, 3)
    sink = aa.LocalAppendOnlyFileSink(str(tmp_path / "a.jsonl"))
    anc = eng.commitment_anchor(sink, anchor_key)
    assert anc.snapshot()["ok"]
    eng.storage.conn.execute(tamper)
    eng.storage.conn.commit()
    assert not anc.snapshot()["ok"]
    with pytest.raises(aa.AnchorRefused, match="local_chain_invalid"):
        anc.publish(heartbeat=heartbeat)
    assert sink.read_all() == []                      # nothing was published


def test_unanchored_tail_limit_is_exact(tmp_path, anchor_key):
    """max_unanchored_rows=N allows N rows after the last anchor, not N+1."""
    eng, tok = make(tmp_path)
    act(eng, tok, 2)
    anc = eng.commitment_anchor(aa.LocalAppendOnlyFileSink(str(tmp_path / "a.jsonl")), anchor_key)
    anc.publish()
    act(eng, tok, 1, start=2)
    out = anc.verify()
    assert not out["valid"] and "unanchored_rows:1>0" in out["reasons"]
    assert anc.verify(max_unanchored_rows=1)["valid"]
    act(eng, tok, 1, start=3)
    out = anc.verify(max_unanchored_rows=1)
    assert not out["valid"] and "unanchored_rows:2>1" in out["reasons"]
    assert anc.verify(max_unanchored_rows=2)["valid"]
