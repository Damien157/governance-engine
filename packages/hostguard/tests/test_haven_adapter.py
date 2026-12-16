"""hostguard alarms as signed rows in Haven's audit log (real AuditStorage)."""
import json
import os

import pytest

# Locally these skip without the engine's dependencies. CI sets
# HOSTGUARD_REQUIRE_HAVEN=1 so a missing engine fails instead of skipping.
REQUIRE = os.environ.get("HOSTGUARD_REQUIRE_HAVEN") == "1"
if REQUIRE:
    import certified_governance_unified as cg
else:
    cg = pytest.importorskip("certified_governance_unified")

from hostguard import (  # noqa: E402
    BaselineTamperError,
    FileEvent,
    HavenAlarmLog,
    RansomwareDetector,
    Verdict,
    compare,
    load_baseline,
    save_baseline,
    snapshot,
    triage_file,
)

KEY = b"test-key-0123456789"


@pytest.fixture()
def storage(tmp_path):
    s = cg.AuditStorage(str(tmp_path / "audit.db"), cg.CryptoEngine(private_key_path=str(tmp_path / "k.pem")))
    yield s
    s.close()


def rows(storage):
    return [dict(r) for r in storage.conn.execute(
        "SELECT decision, result, engine_version, metadata, policy_reasons FROM audit_log "
        "ORDER BY timestamp, rowid")]


def burst(log, det, pid, n, t0=0.0):
    v = Verdict.OK
    for i in range(n):
        v = log.observe(det, FileEvent(t0 + i * 0.1, pid, "write", f"/h/d{i}.docx", became_encrypted=True))
        v = log.observe(det, FileEvent(t0 + i * 0.1, pid, "rename", f"/h/d{i}.docx",
                                       new_path=f"/h/d{i}.docx.locked"))
    return v


def test_each_escalation_is_logged_once(storage):
    log, det = HavenAlarmLog(storage, "laptop-1"), RansomwareDetector()
    assert burst(log, det, 42, 10) == Verdict.BLOCK
    burst(log, det, 42, 10, t0=5.0)                          # latched: nothing more logged
    rs = rows(storage)
    assert [r["decision"] for r in rs] == ["REVIEW", "BLOCK"]
    md = json.loads(rs[1]["metadata"])["hostguard"]
    assert md["kind"] == "ransomware" and md["pid"] == 42 and md["verdict"] == "BLOCK"
    assert md["host"] == "laptop-1"
    assert rs[1]["result"] == "hostguard" and rs[1]["engine_version"].startswith("hostguard ")
    assert storage.verify_chain()["valid"]


def test_canary_logs_a_block_straight_away(storage):
    log = HavenAlarmLog(storage, "laptop-1")
    det = RansomwareDetector(canaries={"/h/~$canary.docx"})
    assert log.observe(det, FileEvent(0.0, 5, "write", "/h/~$canary.docx")) == Verdict.BLOCK
    rs = rows(storage)
    assert [r["decision"] for r in rs] == ["BLOCK"]
    assert any("canary" in x for x in json.loads(rs[0]["policy_reasons"]))


def test_operator_reset_is_recorded(storage):
    log, det = HavenAlarmLog(storage, "laptop-1"), RansomwareDetector()
    burst(log, det, 7, 10)
    log.reset(det, 7, operator="damien")
    assert det.verdict(7) == Verdict.OK
    md = json.loads(rows(storage)[-1]["metadata"])["hostguard"]
    assert md == {"kind": "ransomware_reset", "host": "laptop-1", "pid": 7, "was": "BLOCK",
                  "operator": "damien"}
    burst(log, det, 7, 10, t0=100.0)                         # a new escalation is logged again
    assert [r["decision"] for r in rows(storage)][-2:] == ["REVIEW", "BLOCK"]
    with pytest.raises(ValueError):
        log.reset(det, 7, operator=" ")


def test_integrity_findings_and_tamper(storage, tmp_path):
    log = HavenAlarmLog(storage, "server-2")
    w = tmp_path / "w"
    w.mkdir()
    (w / "a").write_text("1")
    base, _ = snapshot([w])
    bf = tmp_path / "b.json"
    save_baseline(base, bf, KEY)
    cur, unread = snapshot([w])
    assert log.integrity(compare(base, cur, unread), str(bf)) is None      # clean: nothing logged
    (w / "a").write_text("2")
    cur, unread = snapshot([w])
    entry = log.integrity(compare(base, cur, unread), str(bf))
    assert entry
    bf.write_text(bf.read_text().replace('"hmac_sha256": "', '"hmac_sha256": "0'))
    with pytest.raises(BaselineTamperError) as e:
        load_baseline(bf, KEY)
    log.tamper(e.value, str(bf))
    rs = rows(storage)
    assert [r["decision"] for r in rs] == ["REVIEW", "BLOCK"]
    assert json.loads(rs[0]["metadata"])["hostguard"]["counts"]["modified"] == 1
    assert json.loads(rs[1]["metadata"])["hostguard"]["kind"] == "baseline_tamper"


def test_triage_hit_is_logged_and_a_clean_file_is_not(storage, tmp_path):
    log = HavenAlarmLog(storage, "laptop-1")
    bad = tmp_path / "invoice.pdf.exe"
    bad.write_bytes(b"MZ" + b"\0" * 100)
    ok = tmp_path / "notes.txt"
    ok.write_text("hello")
    assert log.triage(triage_file(ok)) is None
    assert log.triage(triage_file(bad))
    assert [r["decision"] for r in rows(storage)] == ["REVIEW"]


def test_never_writes_allow(storage):
    log = HavenAlarmLog(storage, "h")
    with pytest.raises(ValueError):
        log._log("x", "ALLOW", {}, [])
    assert rows(storage) == []


def test_a_failed_audit_write_propagates(tmp_path):
    class Broken:
        def log_decision(self, **kw):
            raise OSError("disk full")
    log, det = HavenAlarmLog(Broken(), "h"), RansomwareDetector(canaries={"/c"})
    with pytest.raises(OSError):
        log.observe(det, FileEvent(0.0, 1, "write", "/c"))
    assert det.verdict(1) == Verdict.BLOCK                   # the detector still latched


def test_bad_construction_is_refused(storage):
    with pytest.raises(TypeError):
        HavenAlarmLog(object(), "h")
    for host in ("", "  ", None):
        with pytest.raises(ValueError):
            HavenAlarmLog(storage, host)


def test_rows_do_not_disturb_decision_replay(storage):
    log, det = HavenAlarmLog(storage, "laptop-1"), RansomwareDetector()
    burst(log, det, 1, 10)
    out = storage.replay_decisions()
    assert out["valid"] and out["checked"] == 0 and out["not_replayable"] == 2


def test_haven_uev_accepts_the_chain(storage, tmp_path):
    if REQUIRE:
        import haven_uev.checks as checks
        import haven_uev.evidence as uev
    else:
        uev = pytest.importorskip("haven_uev.evidence")
        checks = pytest.importorskip("haven_uev.checks")
    log, det = HavenAlarmLog(storage, "laptop-1"), RansomwareDetector()
    burst(log, det, 1, 10)
    storage.close()
    ev = uev.load(str(tmp_path / "audit.db"))
    r = checks.check_decision_replay(ev)
    assert r.status != "FAIL", r
    assert r.stats["rows_by_kind"]["other"] == 2
