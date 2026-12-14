"""Production use: bounded memory on long chains, snapshot hygiene,
monitoring exit codes (--require) and the human summary."""
from __future__ import annotations

import gc
import json
import os
import sqlite3
import tracemalloc
from pathlib import Path

import pytest
from conftest import World, sql
from haven_uev import assess, load
from haven_uev.cli import main
from haven_uev.report import ALL_CHECKS, parse_required, summary


def _grow(src_db: str, dst: Path, copies: int, only=None) -> str:
    """A long chain built by repeating real rows under new ids (signatures and
    links stop matching, which is fine for measuring resources). ``only``
    limits the repeated rows to these ids."""
    out = str(dst)
    c0 = sqlite3.connect(src_db)
    c0.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    c0.close()
    c = sqlite3.connect(out)
    sqlite3.connect(src_db).backup(c)
    cols = [r[1] for r in c.execute("PRAGMA table_info(audit_log)")]
    n0 = c.execute("SELECT COUNT(*) FROM audit_log").fetchone()[0]
    sel = ", ".join(("id || ':' || ?" if k == "id" else "timestamp + ?" if k == "timestamp" else k)
                    for k in cols)
    pick = "rowid <= ?" if not only else f"id IN ({','.join('?' * len(only))})"
    pick_args = (n0,) if not only else tuple(only)
    for i in range(1, copies):
        c.execute(f"INSERT INTO audit_log ({', '.join(cols)}) SELECT {sel} FROM audit_log "
                  f"WHERE {pick}", (str(i), i * 1e6) + pick_args)
    c.commit()
    c.close()
    return out


def _peak_bytes(db: str, w: World) -> int:
    gc.collect()
    tracemalloc.start()
    with load(db) as ev:
        assess(ev, w.trust())
    peak = tracemalloc.get_traced_memory()[1]
    tracemalloc.stop()
    return peak


def test_memory_does_not_grow_with_chain_length(world: World, tmp_path):
    """Ordinary decision rows (REVIEW / BLOCK / unreplayable ALLOW) cost no
    memory per row. Approvals and Haven proposals with lifecycle steps are
    remembered to catch reuse, so memory grows with how many of those exist."""
    plain = [world.ids["review1"], world.ids["review2"], world.ids["block"]]
    world.log({"x": 1}, "ALLOW", {"note": "no inputs"})   # an unreplayable ALLOW too
    plain.append(world.eng.storage.conn.execute(
        "SELECT id FROM audit_log ORDER BY timestamp DESC LIMIT 1").fetchone()[0])
    small = _grow(world.db, tmp_path / "small.db", 1000, plain)
    large = _grow(world.db, tmp_path / "large.db", 8000, plain)   # 8x the rows
    with load(large) as ev:
        assert ev.count >= 8000 * 4
    p_small, p_large = _peak_bytes(small, world), _peak_bytes(large, world)
    assert p_large < 1.2 * p_small + 500_000, (p_small, p_large)   # flat, not 8x


def test_findings_are_capped_on_a_badly_broken_chain(world: World, tmp_path):
    big = _grow(world.db, tmp_path / "broken.db", 400)
    with load(big) as ev:
        rep = assess(ev, world.trust())
    c = {x["id"]: x for x in rep["checks"]}
    assert c["UEV-01"]["status"] == "FAIL"
    assert len(c["UEV-01"]["findings"]) <= 200 and c["UEV-01"]["stats"].get("findings_truncated")


def test_snapshot_is_private_and_removed(world: World, tmp_path):
    wd = tmp_path / "work"
    wd.mkdir()
    with load(world.db, workdir=str(wd)) as ev:
        inside = list(wd.iterdir())
        assert len(inside) == 1 and (inside[0] / "snapshot.db").exists()
        assert ev.rows[0].index == 0 and ev.rows[-1].index == ev.count - 1
        with pytest.raises(IndexError):
            ev.rows[ev.count]
        assert ev.get("no-such-id") is None
    assert list(wd.iterdir()) == []


def test_failed_load_leaves_nothing_behind(tmp_path):
    wd = tmp_path / "work"
    wd.mkdir()
    junk = tmp_path / "junk.db"
    junk.write_bytes(b"x" * 4096)
    with pytest.raises(Exception):
        load(str(junk), workdir=str(wd))
    empty = tmp_path / "empty.db"
    sqlite3.connect(str(empty)).execute("CREATE TABLE other (x)").connection.commit()
    with pytest.raises(Exception):
        load(str(empty), workdir=str(wd))
    assert list(wd.iterdir()) == []


# --- monitoring: --require -----------------------------------------------------------

def test_required_defaults_to_all_and_is_signed(world: World):
    rep, _ = world.assess()
    assert rep["required"]["checks"] == list(ALL_CHECKS)
    assert rep["required"]["status"] == rep["overall"] == "INDETERMINATE"


def test_require_implemented_passes_on_genuine_evidence(world: World):
    with load(world.db) as ev:
        rep = assess(ev, world.trust(), required=parse_required("implemented"))
    assert rep["required"]["status"] == "PASS"
    assert rep["overall"] == "INDETERMINATE"          # still honest about the rest


def test_require_never_silences_a_failure(world: World):
    db = world.copy()
    sql(db, "UPDATE audit_log SET decision = 'ALLOW' WHERE id = ?", (world.ids["block"],))
    with load(db) as ev:
        rep = assess(ev, world.trust(), required=parse_required("UEV-10"))
    assert rep["overall"] == "FAIL"
    assert rep["required"]["status"] == "FAIL"         # UEV-01 failed outside the required set


@pytest.mark.parametrize("spec", ["", "UEV-99", "uev-01,nope", ","])
def test_unknown_required_checks_are_refused(spec):
    with pytest.raises(ValueError):
        parse_required(spec)


def test_required_ids_are_normalised():
    assert parse_required(" uev-02, UEV-01 ") == ("UEV-01", "UEV-02")


def _files(w: World):
    d = w.dir
    (d / "audit.pub.pem").write_bytes(w.eng.crypto.public_pem)
    (d / "anchor.pub.pem").write_bytes(w.anchor_key.public_pem)
    (d / "anchors.json").write_text(json.dumps(w.sink.read_all()))
    (d / "policy.json").write_text(json.dumps(w.policy_doc()))
    main(["keygen", "--out-private", str(d / "v.pem"), "--out-public", str(d / "v.pub.pem")])
    return d, ["verify", "--db", w.db, "--audit-key", str(d / "audit.pub.pem"),
               "--anchor-key", str(d / "anchor.pub.pem"), "--anchors", str(d / "anchors.json"),
               "--chain-id", "test-chain", "--policy", str(d / "policy.json"),
               "--report-key", str(d / "v.pem")]


def test_cli_monitoring_exit_codes(world: World, capsys):
    d, args = _files(world)
    assert main(args + ["--out", str(d / "a.json")]) == 2                          # all: INDETERMINATE
    assert main(args + ["--require", "implemented", "--out", str(d / "b.json")]) == 0
    assert main(args + ["--require", "UEV-99", "--out", str(d / "c.json")]) == 2   # refused
    assert not (d / "c.json").exists()
    assert main(["check-report", str(d / "b.json"), "--verifier-key", str(d / "v.pub.pem")]) == 0
    # The required status is signed: editing it breaks the signature.
    rep = json.loads((d / "a.json").read_text())
    rep["required"]["status"] = "PASS"
    (d / "e.json").write_text(json.dumps(rep))
    assert main(["check-report", str(d / "e.json"), "--verifier-key", str(d / "v.pub.pem")]) == 2
    db = world.copy()
    sql(db, "UPDATE audit_log SET decision='ALLOW' WHERE id = ?", (world.ids["block"],))
    args[2] = db
    assert main(args + ["--require", "implemented", "--out", str(d / "f.json")]) == 1


def test_cli_workdir_is_cleaned(world: World, tmp_path):
    d, args = _files(world)
    wd = tmp_path / "wd"
    wd.mkdir()
    main(args + ["--workdir", str(wd), "--out", str(d / "w.json")])
    assert list(wd.iterdir()) == []


# --- human summary ----------------------------------------------------------------------

def test_summary_names_failures_and_missing_evidence(world: World, capsys):
    d, args = _files(world)
    db = world.copy()
    sql(db, "UPDATE audit_log SET decision='ALLOW' WHERE id = ?", (world.ids["block"],))
    args[2] = db
    main(args + ["--out", str(d / "s.json")])
    capsys.readouterr()
    rc = main(["summary", str(d / "s.json"), "--verifier-key", str(d / "v.pub.pem")])
    out = capsys.readouterr().out
    assert rc == 1
    assert "OVERALL: FAIL" in out and "Report signature: valid" in out
    assert "FAIL AUDIT_HASH_MISMATCH x1" in out and world.ids["block"] in out
    assert "missing:" in out and "not independently reviewed" in out
    rep = json.loads((d / "s.json").read_text())
    rep["checks"][0]["status"] = "PASS"
    (d / "t.json").write_text(json.dumps(rep))
    assert main(["summary", str(d / "t.json"), "--verifier-key", str(d / "v.pub.pem")]) == 2
    assert "Report signature: INVALID" in capsys.readouterr().out


def test_summary_without_key_says_unchecked(world: World):
    rep, _ = world.assess()
    text = summary(rep)
    assert "Report signature" not in text
    text = summary(rep, signature="not checked")
    assert "not checked" in text and "UEV-07" in text


def test_report_files_are_not_world_writable(world: World):
    d, args = _files(world)
    main(args + ["--out", str(d / "p.json")])
    assert oct(os.stat(d / "v.pem").st_mode & 0o777) == "0o600"
    assert not os.stat(d / "p.json").st_mode & 0o002
