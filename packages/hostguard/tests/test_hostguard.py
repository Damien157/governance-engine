import gzip
import json
import os

import pytest
from hostguard import (
    BaselineTamperError,
    DetectorConfig,
    FileEvent,
    RansomwareDetector,
    Verdict,
    compare,
    load_baseline,
    looks_encrypted,
    save_baseline,
    shannon_entropy,
    snapshot,
    triage_file,
)
from hostguard.cli import main

KEY = b"test-key-0123456789"


# ---------- entropy ----------
def test_entropy_bounds():
    assert shannon_entropy(b"") == 0.0
    assert shannon_entropy(b"a" * 100) == 0.0
    assert shannon_entropy(bytes(range(256)) * 4) == pytest.approx(8.0)


def test_random_bytes_look_encrypted():
    assert looks_encrypted(os.urandom(64 * 1024))


def test_text_not_encrypted():
    assert not looks_encrypted(b"The quick brown fox jumps over the lazy dog. " * 500)


def test_gzip_not_flagged_because_of_magic():
    data = gzip.compress(os.urandom(32 * 1024))
    assert data.startswith(b"\x1f\x8b")
    assert not looks_encrypted(data)


def test_short_samples_never_flagged():
    assert not looks_encrypted(os.urandom(100))


# ---------- integrity ----------
def test_integrity_detects_add_remove_modify_mode(tmp_path):
    d = tmp_path / "watch"
    d.mkdir()
    (d / "a.txt").write_text("alpha")
    (d / "b.txt").write_text("beta")
    (d / "c.sh").write_text("echo")
    base, _ = snapshot([d])
    (d / "a.txt").write_text("ALPHA")
    (d / "b.txt").unlink()
    (d / "new.txt").write_text("x")
    os.chmod(d / "c.sh", 0o755)
    cur, unread = snapshot([d])
    r = compare(base, cur, unread)
    assert r.modified == [str(d / "a.txt")]
    assert r.removed == [str(d / "b.txt")]
    assert r.added == [str(d / "new.txt")]
    assert r.mode_changed == [str(d / "c.sh")]
    assert not r.clean


def test_integrity_clean_when_unchanged(tmp_path):
    (tmp_path / "f").write_text("same")
    base, _ = snapshot([tmp_path])
    cur, unread = snapshot([tmp_path])
    assert compare(base, cur, unread).clean


def test_symlinks_not_followed(tmp_path):
    outside = tmp_path / "outside.txt"
    outside.write_text("secret")
    w = tmp_path / "w"
    w.mkdir()
    (w / "link").symlink_to(outside)
    recs, _ = snapshot([w])
    assert recs == {}


def test_baseline_roundtrip_and_tamper(tmp_path):
    (tmp_path / "f").write_text("x")
    recs, _ = snapshot([tmp_path])
    bf = tmp_path.parent / (tmp_path.name + "-baseline.json")
    save_baseline(recs, bf, KEY)
    assert load_baseline(bf, KEY) == recs

    doc = json.loads(bf.read_text())
    path = next(iter(doc["records"]))
    doc["records"][path][0] = "0" * 64       # attacker "approves" a modified file
    bf.write_text(json.dumps(doc))
    with pytest.raises(BaselineTamperError):
        load_baseline(bf, KEY)


def test_baseline_wrong_key_and_garbage_fail_closed(tmp_path):
    bf = tmp_path / "b.json"
    save_baseline({}, bf, KEY)
    with pytest.raises(BaselineTamperError):
        load_baseline(bf, b"another-key-xxxxxxxx")
    bf.write_text("not json")
    with pytest.raises(BaselineTamperError):
        load_baseline(bf, KEY)
    bf.write_text(json.dumps({"records": {}}))   # tag removed
    with pytest.raises(BaselineTamperError):
        load_baseline(bf, KEY)


def test_unsigned_baseline_refused(tmp_path):
    with pytest.raises(ValueError):
        save_baseline({}, tmp_path / "b.json", b"")


# ---------- ransomware ----------
def _burst(det, pid, n, t0=0.0, dt=0.1):
    v = Verdict.OK
    for i in range(n):
        t = t0 + i * dt
        v = det.observe(FileEvent(t, pid, "write", f"/home/u/doc{i}.docx", became_encrypted=True))
        v = det.observe(FileEvent(t, pid, "rename", f"/home/u/doc{i}.docx",
                                  new_path=f"/home/u/doc{i}.docx.locked"))
    return v


def test_encryption_burst_blocks():
    det = RansomwareDetector()
    assert _burst(det, 42, 10) == Verdict.BLOCK


def test_normal_editing_stays_ok():
    det = RansomwareDetector()
    v = Verdict.OK
    for i in range(50):        # 50 ordinary saves over 50 s, nothing encrypted
        v = det.observe(FileEvent(float(i), 7, "write", f"/home/u/notes{i % 3}.md"))
        v = det.observe(FileEvent(float(i), 7, "rename", "/home/u/x.tmp", new_path="/home/u/x.md"))
    assert v == Verdict.OK


def test_slow_spread_below_window_rate_is_caught_by_the_long_window():
    # 0.1.x pinned this as a blind spot. 0.2.0 adds a one-hour window.
    det = RansomwareDetector(DetectorConfig(window_s=10.0))
    v = Verdict.OK
    for i in range(30):        # one encrypted write every 5 s -> at most 3 in a 10 s window
        v = det.observe(FileEvent(i * 5.0, 9, "write", f"/f{i}", became_encrypted=True))
    assert v == Verdict.SUSPICIOUS
    assert any("long window" in r for r in det.reasons(9))


def test_latch_does_not_clear_by_itself_but_reset_does():
    det = RansomwareDetector()
    _burst(det, 42, 10)
    v = det.observe(FileEvent(1000.0, 42, "write", "/home/u/later.txt"))
    assert v == Verdict.BLOCK
    det.reset(42)
    assert det.verdict(42) == Verdict.OK


def test_canary_is_immediate_block():
    det = RansomwareDetector(canaries={"/home/u/Documents/~$canary.docx"})
    v = det.observe(FileEvent(0.0, 5, "write", "/home/u/Documents/~$canary.docx"))
    assert v == Verdict.BLOCK
    assert any("canary" in r for r in det.reasons(5))


def test_processes_isolated():
    det = RansomwareDetector()
    _burst(det, 1, 10)
    assert det.verdict(1) == Verdict.BLOCK
    assert det.verdict(2) == Verdict.OK


# ---------- triage ----------
def test_triage_double_extension(tmp_path):
    f = tmp_path / "invoice.pdf.exe"
    f.write_bytes(b"MZ" + b"\0" * 100)
    r = triage_file(f)
    assert any("double extension" in x for x in r.reasons)


def test_triage_rtl_override(tmp_path):
    f = tmp_path / "invoice\u202efdp.exe"
    f.write_bytes(b"MZ")
    r = triage_file(f)
    assert any("right-to-left" in x for x in r.reasons)


def test_triage_masquerading_executable(tmp_path):
    f = tmp_path / "photo.jpg"
    f.write_bytes(b"\x7fELF" + b"\0" * 100)
    r = triage_file(f)
    assert any("ELF executable content" in x for x in r.reasons)


def test_triage_benign_file_scores_zero(tmp_path):
    f = tmp_path / "notes.txt"
    f.write_text("hello")
    assert triage_file(f).score == 0


def test_triage_macro_markers_only_in_office_containers(tmp_path):
    ole = tmp_path / "report.doc"
    ole.write_bytes(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"\0" * 64 + b"VBA_PROJECT AutoOpen")
    assert any("macro" in x for x in triage_file(ole).reasons)
    src = tmp_path / "scanner.py"
    src.write_text("MARKERS = (b'AutoOpen', b'Document_Open')  # just text in source code")
    assert triage_file(src).score == 0


# ---------- cli ----------
def test_cli_baseline_check_and_tamper(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("HOSTGUARD_KEY", KEY.decode())
    w = tmp_path / "w"
    w.mkdir()
    (w / "a").write_text("1")
    bf = tmp_path / "b.json"
    assert main(["baseline", str(bf), str(w)]) == 0
    assert main(["check", str(bf), str(w)]) == 0
    (w / "a").write_text("2")
    assert main(["check", str(bf), str(w)]) == 1
    bf.write_text(bf.read_text().replace('"hmac_sha256": "', '"hmac_sha256": "0'))
    assert main(["check", str(bf), str(w)]) == 2


def test_cli_refuses_short_key(tmp_path, monkeypatch):
    monkeypatch.setenv("HOSTGUARD_KEY", "short")
    with pytest.raises(SystemExit):
        main(["baseline", str(tmp_path / "b.json"), str(tmp_path)])

def test_an_unreadable_file_is_not_clean(tmp_path):
    (tmp_path / "f").write_text("x")
    base, _ = snapshot([tmp_path])
    cur, _ = snapshot([tmp_path])
    r = compare(base, cur, [str(tmp_path / "f")])
    assert r.unreadable == [str(tmp_path / "f")] and not r.clean
