"""0.2.0: the long window (low-and-slow ransomware) and config validation."""
import math

import pytest
from hostguard import DetectorConfig, FileEvent, RansomwareDetector, Verdict


def enc(t, pid=1, i=0):
    return FileEvent(t, pid, "write", f"/home/u/f{i}.docx", became_encrypted=True)


def test_slow_encryption_reaches_block():
    det = RansomwareDetector()
    v = Verdict.OK
    for i in range(70):        # one every 30 s: 70 in 35 minutes, never a burst
        v = det.observe(enc(i * 30.0, i=i))
    assert v == Verdict.BLOCK


def test_burst_window_alone_would_have_missed_it():
    det = RansomwareDetector(DetectorConfig(long_suspicious_score=1e9, long_block_score=1e9))
    for i in range(70):
        det.observe(enc(i * 30.0, i=i))
    assert det.verdict(1) == Verdict.OK


def test_thresholds_are_inclusive():
    cfg = DetectorConfig()
    det = RansomwareDetector(cfg)
    for i in range(int(cfg.long_suspicious_score) - 1):
        det.observe(enc(i * 30.0, i=i))
    assert det.verdict(1) == Verdict.OK
    det.observe(enc(600.0, i=999))                            # still inside the hour
    assert det.verdict(1) == Verdict.SUSPICIOUS          # exactly 20 in the hour


def test_deletes_do_not_count_toward_the_long_window():
    det = RansomwareDetector()
    for i in range(500):       # someone clearing old downloads over an hour
        det.observe(FileEvent(i * 7.0, 3, "delete", f"/home/u/Downloads/x{i}"))
    assert det.verdict(3) == Verdict.OK


def test_events_older_than_the_long_window_drop_out():
    det = RansomwareDetector()
    for i in range(19):
        det.observe(enc(i * 10.0, i=i))
    for i in range(19):        # the next 19 come more than an hour later
        det.observe(enc(5000.0 + i * 10.0, i=100 + i))
    assert det.verdict(1) == Verdict.OK


def test_slower_than_the_long_window_is_still_a_blind_spot():
    """Documents the remaining limit: one encrypted file every 5 minutes is
    12 an hour, under the default 20."""
    det = RansomwareDetector()
    for i in range(200):
        det.observe(enc(i * 300.0, i=i))
    assert det.verdict(1) == Verdict.OK


def test_odd_renames_count_toward_the_long_window():
    det = RansomwareDetector()
    for i in range(25):
        det.observe(FileEvent(i * 30.0, 4, "rename", f"/d/{i}.docx", new_path=f"/d/{i}.docx.locked"))
    assert det.verdict(4) == Verdict.SUSPICIOUS


def test_memory_stays_bounded_once_latched():
    det = RansomwareDetector()
    for i in range(70):
        det.observe(enc(i * 30.0, i=i))
    assert det.verdict(1) == Verdict.BLOCK
    st = det._procs[1]
    before = (len(st.events), len(st.slow_events))
    for i in range(10_000):
        det.observe(enc(3000.0 + i * 0.001, i=i))
    assert (len(st.events), len(st.slow_events)) == before


@pytest.mark.parametrize("field,value", [
    ("window_s", 0), ("window_s", -1), ("block_score", math.nan), ("suspicious_score", math.inf),
    ("long_block_score", 0), ("w_encrypted_write", 0), ("w_canary", 1.0), ("long_window_s", 5.0),
    ("suspicious_score", 20.0), ("long_suspicious_score", 100.0), ("window_s", True), ("block_score", "15"),
])
def test_settings_that_would_disable_detection_are_refused(field, value):
    cfg = DetectorConfig()
    setattr(cfg, field, value)
    with pytest.raises(ValueError):
        RansomwareDetector(cfg)


def test_suspicious_does_not_fall_back_to_ok_when_things_go_quiet():
    det = RansomwareDetector()
    for i in range(6):                                       # burst score 6: SUSPICIOUS
        det.observe(enc(i * 0.1, i=i))
    assert det.verdict(1) == Verdict.SUSPICIOUS
    v = det.observe(FileEvent(10_000.0, 1, "write", "/h/quiet.txt"))   # both windows empty now
    assert v == Verdict.SUSPICIOUS


def test_block_threshold_is_inclusive():
    cfg = DetectorConfig()
    det = RansomwareDetector(cfg)
    for i in range(int(cfg.long_block_score) - 1):          # 59 in the hour: SUSPICIOUS
        det.observe(enc(i * 30.0, i=i))
    assert det.verdict(1) == Verdict.SUSPICIOUS
    det.observe(enc(59 * 30.0, i=59))                         # exactly 60
    assert det.verdict(1) == Verdict.BLOCK
