"""The five v0.1 requirements: read-only, independent trust inputs,
fail-closed reporting, signed reports, adversarial coverage (other file)."""
from __future__ import annotations

import ast
import copy
import hashlib
import json
import os
from pathlib import Path

import pytest
from conftest import World, build
from haven_uev import EvidenceError, load, sign_report, verify_report
from haven_uev.cli import main
from haven_uev.report import generate_keypair, load_report_public_key, load_signing_key

SRC = Path(__file__).resolve().parents[1] / "src" / "haven_uev"


def _sha(path: str):
    if not os.path.exists(path):
        return None
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


# --- 1. read-only ----------------------------------------------------------------

def test_verifying_never_changes_the_evidence(world: World):
    # live WAL-mode DB with un-checkpointed rows
    world.engine_run()
    files = [world.db, world.db + "-wal"]
    assert os.path.exists(world.db + "-wal")
    before = [_sha(f) for f in files]
    rows_before = world.eng.storage.conn.execute("SELECT COUNT(*) FROM audit_log").fetchone()[0]
    for _ in range(2):
        world.assess()
    assert [_sha(f) for f in files] == before
    assert world.eng.storage.conn.execute("SELECT COUNT(*) FROM audit_log").fetchone()[0] == rows_before
    assert len(load(world.db).rows) == rows_before   # saw the WAL rows too


def test_engine_keeps_working_after_verification(world: World):
    world.assess()
    assert world.engine_run()["decision"] == "REVIEW"
    assert world.eng.storage.verify_chain()["valid"]


# --- 2. independence of code and trust inputs ------------------------------------------

FORBIDDEN = {"certified_governance_unified", "governed_stack", "haven_core", "governance_engine"}


def test_verifier_source_imports_nothing_from_the_system_it_verifies():
    for p in SRC.glob("*.py"):
        tree = ast.parse(p.read_text())
        for node in ast.walk(tree):
            names = []
            if isinstance(node, ast.Import):
                names = [a.name for a in node.names]
            elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
                names = [node.module]
            for n in names:
                assert n.split(".")[0] not in FORBIDDEN, f"{p.name} imports {n}"


def test_trust_comes_only_from_the_supplied_inputs(world: World):
    """Evidence alone, with nothing trusted, can't PASS anything that needs trust."""
    _, c = world.assess(audit_keys=[], anchor_keys=[], anchors=[], policy=None)
    for cid in ("UEV-01", "UEV-02", "UEV-06", "UEV-10"):
        assert c[cid]["status"] == "INDETERMINATE", cid


# --- 3. fail-closed reporting ------------------------------------------------------------

def test_overall_is_never_pass_while_checks_are_missing(world: World):
    rep, c = world.assess()
    assert rep["implemented_scope"]["status"] == "PASS"
    assert rep["overall"] == "INDETERMINATE"
    for cid in ("UEV-03", "UEV-04", "UEV-07", "UEV-08", "UEV-09", "UEV-11", "UEV-12"):
        assert c[cid]["status"] == "INDETERMINATE"
        assert c[cid]["missing_evidence"], cid


def test_empty_evidence_is_not_a_pass(tmp_path):
    w = build(tmp_path, evidence=False)
    _, c = w.assess(anchors=[])
    assert c["UEV-01"]["status"] == "INDETERMINATE"
    assert c["UEV-05"]["status"] == "INDETERMINATE"


def test_unreadable_evidence_raises(tmp_path):
    with pytest.raises(EvidenceError):
        load(str(tmp_path / "nope.db"))
    junk = tmp_path / "junk.db"
    junk.write_bytes(b"not sqlite at all" * 100)
    with pytest.raises(EvidenceError):
        load(str(junk))


def test_fail_beats_indeterminate(world: World):
    from conftest import sql
    db = world.copy()
    sql(db, "UPDATE audit_log SET result = 'x' WHERE id = ?", (world.ids["allow2"],))
    rep, _ = world.assess(db, anchors=[])
    assert rep["overall"] == "FAIL"


# --- 4. signed reports -------------------------------------------------------------------

@pytest.fixture()
def keys():
    kp = generate_keypair()
    return load_signing_key(kp["private"]), load_report_public_key(kp["public"])


def test_report_signature_round_trip_and_tamper(world: World, keys):
    sk, pk = keys
    rep = sign_report(world.assess()[0], sk)
    assert verify_report(rep, pk)
    for mutate in (
        lambda r: r.__setitem__("overall", "PASS"),
        lambda r: r["checks"][0].__setitem__("status", "FAIL"),
        lambda r: r["inputs"].__setitem__("audit_rows", 1),
        lambda r: r["signature"].__setitem__("key_id", "0" * 16),
        lambda r: r.pop("disclaimer"),
    ):
        bad = copy.deepcopy(rep)
        mutate(bad)
        assert not verify_report(bad, pk)
    other = load_report_public_key(generate_keypair()["public"])
    assert not verify_report(rep, other)
    assert not verify_report("not a report", pk)


def test_report_key_must_be_ed25519(world: World):
    with pytest.raises(TypeError):
        load_signing_key((world.dir / "audit.pem").read_bytes())  # the engine's own RSA key


def test_report_is_reproducible(world: World):
    a, _ = world.assess(now=1_800_000_000.0)
    b, _ = world.assess(now=1_800_000_000.0)
    assert json.dumps(a, sort_keys=True) == json.dumps(b, sort_keys=True)


def test_report_names_its_inputs_and_build(world: World):
    rep, _ = world.assess()
    i = rep["inputs"]
    assert i["audit_rows"] == len(load(world.db).rows)
    assert len(i["evidence_content_digest"]) == 64 and len(i["trust_inputs_digest"]) == 64
    assert rep["verifier"]["version"] == "0.1.0" and len(rep["verifier"]["build_digest"]) == 64
    assert "not independently reviewed" in rep["disclaimer"]


def test_report_changes_when_evidence_changes(world: World):
    a, _ = world.assess(now=1.0)
    world.engine_run()
    b, _ = world.assess(now=1.0)
    assert a["inputs"]["evidence_content_digest"] != b["inputs"]["evidence_content_digest"]


# --- CLI ---------------------------------------------------------------------------------

def _files(w: World):
    d = w.dir
    (d / "audit.pub.pem").write_bytes(w.eng.crypto.public_pem)
    (d / "anchor.pub.pem").write_bytes(w.anchor_key.public_pem)
    (d / "anchors.json").write_text(json.dumps(w.sink.read_all()))
    (d / "policy.json").write_text(json.dumps(w.policy_doc()))
    return d


def test_cli_end_to_end(world: World, capsys):
    d = _files(world)
    assert main(["keygen", "--out-private", str(d / "v.pem"), "--out-public", str(d / "v.pub.pem")]) == 0
    args = ["verify", "--db", world.db, "--audit-key", str(d / "audit.pub.pem"),
            "--anchor-key", str(d / "anchor.pub.pem"), "--anchors", str(d / "anchors.json"),
            "--chain-id", "test-chain", "--policy", str(d / "policy.json"),
            "--report-key", str(d / "v.pem")]
    assert main(args + ["--out", str(d / "r1.json")]) == 2          # INDETERMINATE overall
    out = capsys.readouterr().out
    assert "UEV-01 PASS" in out and "implemented checks: PASS" in out
    assert main(["check-report", str(d / "r1.json"), "--verifier-key", str(d / "v.pub.pem")]) == 2
    # tampered evidence -> FAIL exit code
    from conftest import sql
    db = world.copy()
    sql(db, "UPDATE audit_log SET decision='ALLOW' WHERE id = ?", (world.ids["block"],))
    args[2] = db
    assert main(args + ["--out", str(d / "r2.json")]) == 1
    # tampered report -> rejected
    rep = json.loads((d / "r1.json").read_text())
    rep["overall"] = "PASS"
    (d / "r3.json").write_text(json.dumps(rep))
    assert main(["check-report", str(d / "r3.json"), "--verifier-key", str(d / "v.pub.pem")]) == 2
    assert "INVALID" in capsys.readouterr().err


def test_cli_refuses_to_overwrite_and_reports_bad_inputs(world: World, capsys):
    d = _files(world)
    main(["keygen", "--out-private", str(d / "v.pem"), "--out-public", str(d / "v.pub.pem")])
    assert main(["keygen", "--out-private", str(d / "v.pem"), "--out-public", str(d / "x.pem")]) == 2
    (d / "bad.json").write_text('{"approver_roles": []}')
    assert main(["verify", "--db", world.db, "--audit-key", str(d / "audit.pub.pem"),
                 "--policy", str(d / "bad.json"), "--report-key", str(d / "v.pem"),
                 "--out", str(d / "r.json")]) == 2
    assert "TrustInputError" in capsys.readouterr().err
