"""`haven-uev summary` must not exit 0 for a PASS report whose signature wasn't checked."""
from __future__ import annotations

import json
from pathlib import Path

from conftest import World
from haven_uev.cli import EXIT_SIGNATURE_NOT_CHECKED, main
from test_production import _files


def _pass_report(world: World) -> tuple[Path, Path, Path]:
    """A genuinely signed PASS report (required: implemented), its key, and a forged copy."""
    d, args = _files(world)
    assert main(args + ["--require", "implemented", "--out", str(d / "ok.json")]) == 0
    rep = json.loads((d / "ok.json").read_text())
    assert rep["required"]["status"] == "PASS"
    return d, d / "ok.json", d / "v.pub.pem"


def test_exit_code_is_distinct_from_existing_codes():
    assert EXIT_SIGNATURE_NOT_CHECKED not in (0, 1, 2)


def test_signed_pass_with_key_exits_zero(world: World, capsys):
    d, ok, vkey = _pass_report(world)
    assert main(["summary", str(ok), "--verifier-key", str(vkey)]) == 0
    assert "NOT CHECKED" not in capsys.readouterr().err


def test_pass_without_key_does_not_exit_zero(world: World, capsys):
    d, ok, _ = _pass_report(world)
    assert main(["summary", str(ok)]) == EXIT_SIGNATURE_NOT_CHECKED
    assert "NOT CHECKED" in capsys.readouterr().err


def test_forged_pass_without_key_does_not_exit_zero(world: World, capsys):
    """A report an attacker made up (no signature at all) saying PASS."""
    d, ok, _ = _pass_report(world)
    forged = json.loads(ok.read_text())
    forged.pop("signature", None)
    forged["overall"] = "PASS"
    forged["required"]["status"] = "PASS"
    (d / "forged.json").write_text(json.dumps(forged))
    assert main(["summary", str(d / "forged.json")]) == EXIT_SIGNATURE_NOT_CHECKED
    capsys.readouterr()
    # ...and with the key the forgery is caught as INVALID (existing code 2).
    assert main(["summary", str(d / "forged.json"), "--verifier-key", str(d / "v.pub.pem")]) == 2
    assert "INVALID" in capsys.readouterr().out


def test_tampered_signed_report_with_key_is_invalid(world: World):
    d, ok, vkey = _pass_report(world)
    rep = json.loads(ok.read_text())
    rep["checks"][0]["status"] = "FAIL"
    (d / "t.json").write_text(json.dumps(rep))
    assert main(["summary", str(d / "t.json"), "--verifier-key", str(vkey)]) == 2


def test_non_pass_without_key_keeps_its_code(world: World):
    """FAIL / INDETERMINATE are already non-zero; they keep 1 / 2."""
    d, args = _files(world)
    main(args + ["--out", str(d / "all.json")])           # --require all: INDETERMINATE
    assert main(["summary", str(d / "all.json")]) == 2
    rep = json.loads((d / "all.json").read_text())
    rep["required"]["status"] = "FAIL"
    (d / "f.json").write_text(json.dumps(rep))
    assert main(["summary", str(d / "f.json")]) == 1


def test_allow_unverified_restores_old_exit_but_warns(world: World, capsys):
    d, ok, _ = _pass_report(world)
    capsys.readouterr()
    assert main(["summary", str(ok), "--allow-unverified"]) == 0
    cap = capsys.readouterr()
    assert "NOT CHECKED" in cap.err and "not checked" in cap.out


def test_allow_unverified_does_not_bypass_a_given_key(world: World):
    """With a key, --allow-unverified changes nothing: INVALID stays 2."""
    d, ok, vkey = _pass_report(world)
    rep = json.loads(ok.read_text())
    rep["checks"][0]["status"] = "FAIL"
    (d / "t.json").write_text(json.dumps(rep))
    assert main(["summary", str(d / "t.json"), "--verifier-key", str(vkey),
                 "--allow-unverified"]) == 2
