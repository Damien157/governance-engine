"""Collapse analytics (src/governed_stack/collapse.py): every signal and edge case."""
from __future__ import annotations

import dataclasses
import json
import math
import os
import sys
import tempfile
import unittest
from fractions import Fraction
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
for p in reversed((ROOT / "src", ROOT, ROOT / "hais", ROOT / "imprint" / "src", ROOT / "haven2" / "src")):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

from governed_stack.collapse import (  # noqa: E402
    COLLAPSE, OK, WARN, CollapseConfig, CollapseInputError, CollapseMonitor, DecisionRecord,
    ReviewRecord, analyse, load_from_storage,
)

C = CollapseConfig()


def decs(n_allow, n_other, risk=None):
    return [("ALLOW", risk)] * n_allow + [("REVIEW", risk)] * n_other


def drift_history(base_allow, recent_allow, base_n=200, recent_n=50):
    return decs(base_allow, base_n - base_allow) + decs(recent_allow, recent_n - recent_allow)


def names(res):
    return {s["name"]: s for s in res.signals}


class FloatSub(float):
    pass


class NanFloat(float):
    def __float__(self):
        return float("nan")


class TestInsufficientData(unittest.TestCase):
    def test_empty_is_ok_with_notes_not_a_made_up_baseline(self):
        r = analyse([])
        self.assertEqual((r.level, r.floor, r.signals), (OK, None, ()))
        self.assertTrue(any(n.startswith("insufficient_data:approval_drift") for n in r.notes))
        self.assertTrue(any(n.startswith("insufficient_data:reviews") for n in r.notes))
        self.assertIn("insufficient_data", r.reason_codes)
        self.assertEqual(r.health_score, 1.0)

    def test_full_recent_window_but_short_baseline_does_not_fire(self):
        # 100% ALLOW recently, only 10 baseline rows: no baseline, no drift.
        r = analyse(decs(0, 10) + decs(50, 0))
        self.assertNotIn("approval_drift", names(r))
        self.assertTrue(any("baseline=10" in n for n in r.notes))

    def test_recent_window_too_small(self):
        r = analyse(decs(0, 200) + decs(19, 0), config=CollapseConfig(window=19, min_window=19))
        self.assertIn("approval_drift", names(r))  # 19 == min_window is enough
        r = analyse(decs(15, 0))
        self.assertTrue(any("recent=15" in n for n in r.notes))
        self.assertNotIn("approval_drift", names(r))


class TestApprovalDrift(unittest.TestCase):
    def test_warn(self):
        r = analyse(drift_history(base_allow=30, recent_allow=18))  # 0.15 -> 0.36
        s = names(r)["approval_drift"]
        self.assertEqual((r.level, r.floor, s["level"]), (WARN, "REVIEW", WARN))
        self.assertAlmostEqual(s["delta"], 0.21)
        self.assertAlmostEqual(s["allow_rate_recent"], 0.36)
        self.assertAlmostEqual(s["allow_rate_baseline"], 0.15)
        self.assertGreaterEqual(s["z"], C.drift_z_min)

    def test_collapse(self):
        r = analyse(drift_history(base_allow=40, recent_allow=50))  # 0.2 -> 1.0
        self.assertEqual((r.level, r.floor), (COLLAPSE, "BLOCK"))
        self.assertEqual(names(r)["approval_drift"]["level"], COLLAPSE)

    def test_no_change_no_signal(self):
        r = analyse(drift_history(base_allow=100, recent_allow=25))
        self.assertNotIn("approval_drift", names(r))

    def test_drop_in_allow_rate_never_fires(self):
        r = analyse(drift_history(base_allow=200, recent_allow=0))
        self.assertNotIn("approval_drift", names(r))

    def test_big_delta_but_not_significant(self):
        cfg = CollapseConfig(window=20, baseline=50, min_window=20, min_baseline=50, drift_z_min=10.0)
        r = analyse(drift_history(25, 20, base_n=50, recent_n=20), config=cfg)
        self.assertNotIn("approval_drift", names(r))

    def test_small_delta_significant_but_below_delta_warn(self):
        cfg = CollapseConfig(window=50, baseline=200, drift_delta_warn=0.5, drift_delta_collapse=0.9, drift_z_min=0.5)
        r = analyse(drift_history(100, 40), config=cfg)  # delta 0.3 < 0.5
        self.assertNotIn("approval_drift", names(r))

    def test_delta_exactly_at_threshold_fires(self):
        cfg = CollapseConfig(drift_delta_warn=0.3, drift_delta_collapse=0.6, drift_z_min=1.0)
        r = analyse(drift_history(100, 40), config=cfg)  # delta exactly 0.3
        self.assertEqual(names(r)["approval_drift"]["level"], WARN)

    def test_only_last_window_plus_baseline_counted(self):
        # Ancient history (300 REVIEWs) before the baseline must not dilute it.
        hist = decs(0, 300) + drift_history(100, 40)
        self.assertEqual(names(analyse(hist))["approval_drift"]["n_baseline"], 200)

    def test_all_allow_both_windows_no_signal(self):
        self.assertNotIn("approval_drift", names(analyse(decs(250, 0))))


def reviews(n, dwell=120.0, approved=True, reviewer="r1"):
    return [ReviewRecord(float(i), float(i) + dwell, approved, reviewer) for i in range(n)]


class TestReviews(unittest.TestCase):
    def test_rubber_stamp_warn_and_collapse(self):
        mixed = reviews(5, dwell=1.0, approved=False) + reviews(5, dwell=600.0, approved=False)
        r = analyse([], mixed)
        s = names(r)["review_rubber_stamp"]
        self.assertEqual((s["level"], s["fast"], s["resolved"]), (WARN, 5, 10))
        r = analyse([], reviews(10, dwell=1.0, approved=False))
        self.assertEqual((r.level, names(r)["review_rubber_stamp"]["level"]), (COLLAPSE, COLLAPSE))

    def test_dwell_equal_to_minimum_is_not_fast(self):
        r = analyse([], reviews(10, dwell=C.min_review_dwell_s, approved=False))
        self.assertNotIn("review_rubber_stamp", names(r))

    def test_slow_reviews_no_signal(self):
        r = analyse([], [ReviewRecord(0.0, 600.0, i % 2 == 0, f"r{i % 4}") for i in range(20)])
        self.assertEqual(r.level, OK, r.signals)

    def test_approval_ratio(self):
        r = analyse([], [ReviewRecord(0.0, 600.0, True, f"r{i % 5}") for i in range(20)])
        s = names(r)["review_approval_ratio"]
        self.assertEqual((s["level"], s["ratio"]), (WARN, 1.0))
        self.assertEqual(r.floor, "REVIEW")

    def test_too_few_reviews_is_insufficient(self):
        r = analyse([], reviews(9, dwell=0.0))
        self.assertNotIn("review_rubber_stamp", names(r))
        self.assertTrue(any(n.startswith("insufficient_data:reviews") for n in r.notes))

    def test_backlog(self):
        self.assertEqual(names(analyse([], [], 49)).get("review_backlog"), None)
        self.assertEqual(names(analyse([], [], 50))["review_backlog"]["level"], WARN)
        self.assertEqual(names(analyse([], [], 199))["review_backlog"]["level"], WARN)
        r = analyse([], [], 200)
        self.assertEqual((r.level, r.floor, names(r)["review_backlog"]["level"]), (COLLAPSE, "BLOCK", COLLAPSE))

    def test_only_recent_review_window_counted(self):
        old_fast = reviews(100, dwell=0.0, approved=False)
        new_slow = [ReviewRecord(0.0, 900.0, i % 2 == 0, f"r{i % 5}") for i in range(50)]
        self.assertEqual(analyse([], old_fast + new_slow).level, OK)


class TestConcentration(unittest.TestCase):
    def mk(self, who):
        return [ReviewRecord(0.0, 900.0, True, w) for w in who] + \
            [ReviewRecord(0.0, 900.0, False, "x")] * 5  # keep approval ratio below 0.98

    def test_single_reviewer_fires(self):
        r = analyse([], self.mk(["alice"] * 9 + ["bob"]))
        s = names(r)["review_concentration"]
        self.assertEqual((s["level"], s["top_reviewer_approvals"], s["approvals"], s["share"]), (WARN, 9, 10, 0.9))
        self.assertIn("review_concentration", r.reason_codes)

    def test_spread_does_not_fire(self):
        r = analyse([], self.mk(["a", "b", "c", "d", "e"] * 2))
        self.assertNotIn("review_concentration", names(r))

    def test_share_exactly_at_threshold_fires(self):
        r = analyse([], self.mk(["a"] * 8 + ["b", "c"]))
        self.assertEqual(names(r)["review_concentration"]["share"], 0.8)

    def test_too_few_approvals_is_insufficient(self):
        r = analyse([], [ReviewRecord(0.0, 900.0, True, "a")] * 9 + [ReviewRecord(0.0, 900.0, False, "b")] * 5)
        self.assertNotIn("review_concentration", names(r))
        self.assertTrue(any(n.startswith("insufficient_data:review_concentration") for n in r.notes))

    def test_unknown_reviewers_are_pooled_not_spread(self):
        r = analyse([], self.mk([None] * 10))
        self.assertEqual(names(r)["review_concentration"]["share"], 1.0)

    def test_denials_do_not_count(self):
        revs = [ReviewRecord(0.0, 900.0, False, "a")] * 30 + [ReviewRecord(0.0, 900.0, True, w) for w in "abcdefghij"]
        self.assertNotIn("review_concentration", names(analyse([], revs)))


def margin_hist(base_risk, recent_risk, n_base=200, n_recent=50):
    return [("ALLOW", base_risk)] * n_base + [("ALLOW", recent_risk)] * n_recent


class TestMarginErosion(unittest.TestCase):
    T = 0.5

    def test_warn_on_halved_margin(self):
        r = analyse(margin_hist(0.1, 0.3), risk_review_threshold=self.T)  # 0.4 -> 0.2
        s = names(r)["margin_erosion"]
        self.assertEqual((s["level"], s["ratio"]), (WARN, 0.5))

    def test_collapse(self):
        r = analyse(margin_hist(0.1, 0.45), risk_review_threshold=self.T)  # 0.4 -> 0.05
        s = names(r)["margin_erosion"]
        self.assertEqual((s["level"], r.floor), (COLLAPSE, "BLOCK"))

    def test_stable_margin_no_signal(self):
        r = analyse(margin_hist(0.1, 0.1), risk_review_threshold=self.T)
        self.assertNotIn("margin_erosion", names(r))

    def test_near_limit_fraction(self):
        hist = [("ALLOW", 0.4)] * 200 + [("ALLOW", 0.47)] * 25 + [("ALLOW", 0.3)] * 25
        cfg = CollapseConfig(margin_drop_warn=0.2, margin_drop_collapse=0.1)
        s = names(analyse(hist, config=cfg, risk_review_threshold=self.T))["margin_erosion"]
        self.assertEqual((s["level"], s["near"], s["frac_near"]), (WARN, 25, 0.5))

    def test_near_fraction_fires_without_baseline(self):
        r = analyse([("ALLOW", 0.49)] * 30, risk_review_threshold=self.T)
        self.assertEqual(names(r)["margin_erosion"]["level"], WARN)
        self.assertTrue(any("margin_erosion_baseline" in n for n in r.notes))

    def test_baseline_nonpositive(self):
        r = analyse(margin_hist(0.6, 0.4), risk_review_threshold=self.T)
        s = names(r)["margin_erosion"]
        self.assertTrue(s["baseline_nonpositive"])
        self.assertEqual(s["level"], WARN)

    def test_no_threshold_is_insufficient(self):
        r = analyse(margin_hist(0.1, 0.49))
        self.assertNotIn("margin_erosion", names(r))
        self.assertTrue(any("no risk_review_threshold" in n for n in r.notes))

    def test_unscored_and_non_allow_ignored(self):
        hist = [("ALLOW", 0.1)] * 200 + [("ALLOW", None)] * 30 + [("BLOCK", 0.49)] * 20
        r = analyse(hist, risk_review_threshold=self.T)
        self.assertNotIn("margin_erosion", names(r))
        self.assertTrue(any("recent_allow_scored=0" in n for n in r.notes))


class TestBadInputs(unittest.TestCase):
    """Malformed input is COLLAPSE / BLOCK with score 0, never OK."""

    def assert_collapse(self, r):
        self.assertEqual((r.level, r.floor), (COLLAPSE, "BLOCK"))
        self.assertEqual(r.signals[0]["name"], "invalid_input")
        self.assertEqual(r.health_score, 0.0)
        self.assertEqual(r.reason_codes[0], "invalid_input")

    def test_bad_risk_signals(self):
        for bad in (float("nan"), float("inf"), float("-inf"), True, False, FloatSub(0.1), NanFloat(0.1),
                    Fraction(1, 10), "0.1", 10 ** 400, [0.1]):
            with self.subTest(bad=repr(bad)):
                self.assert_collapse(analyse([("ALLOW", 0.1), ("ALLOW", bad)], risk_review_threshold=0.5))

    def test_bad_decision_labels(self):
        for bad in ("allow", " ALLOW", "REVIEW ", "review", "ALLOW_CANDIDATE", "", None, 1, b"ALLOW"):
            with self.subTest(bad=repr(bad)):
                self.assert_collapse(analyse([(bad, None)]))

    def test_block_spellings_fold_to_block(self):
        r = analyse([(" block ", None), ("Block", None), ("BLOCK", None)])
        self.assertEqual(r.level, OK)

    def test_bad_reviews(self):
        bads = [
            (float("nan"), 10.0, True), (0.0, float("inf"), True), (True, 10.0, True),
            (0.0, 10.0, 1), (0.0, 10.0, "yes"), (10.0, 5.0, True), (FloatSub(0.0), 10.0, True),
            (0.0, 10.0, True, 5), (0.0, 10.0, True, ""), (0.0, 10.0, True, "  "),
        ]
        for bad in bads:
            with self.subTest(bad=repr(bad)):
                self.assert_collapse(analyse([], [bad]))

    def test_bad_pending(self):
        for bad in (-1, True, 1.0, None, float("nan"), "3"):
            with self.subTest(bad=repr(bad)):
                self.assert_collapse(analyse([], [], bad))

    def test_bad_threshold(self):
        for bad in (float("nan"), float("inf"), True, FloatSub(0.5), "0.5"):
            with self.subTest(bad=repr(bad)):
                self.assert_collapse(analyse([], risk_review_threshold=bad))

    def test_bad_shapes(self):
        self.assert_collapse(analyse([("ALLOW",)]))
        self.assert_collapse(analyse([42]))
        self.assert_collapse(analyse(None))
        self.assert_collapse(analyse([], [(1.0,)]))

    def test_bad_config_rejected_at_construction(self):
        bads = [dict(window=0), dict(window=True), dict(window=50.0), dict(drift_delta_warn=0.3, drift_delta_collapse=0.2),
                dict(drift_delta_warn=float("nan")), dict(drift_z_min=0.0), dict(min_review_dwell_s=30),
                dict(rubber_stamp_frac_warn=0.95, rubber_stamp_frac_collapse=0.9), dict(backlog_warn=300),
                dict(margin_drop_warn=0.2, margin_drop_collapse=0.3), dict(margin_drop_warn=1.0),
                dict(min_window=60), dict(min_reviews=60), dict(review_concentration_warn=1.5),
                dict(min_concentration_approvals=0), dict(review_approval_warn=FloatSub(0.9))]
        for kw in bads:
            with self.subTest(**{k: repr(v) for k, v in kw.items()}):
                with self.assertRaises(CollapseInputError):
                    CollapseConfig(**kw)

    def test_config_mutated_after_construction_is_collapse(self):
        cfg = CollapseConfig()
        object.__setattr__(cfg, "drift_delta_warn", float("nan"))
        self.assertEqual(analyse(drift_history(100, 40), config=cfg).level, COLLAPSE)
        cfg = CollapseConfig()
        object.__setattr__(cfg, "backlog_warn", 10 ** 9)  # inverted vs backlog_collapse
        self.assertEqual(analyse([], [], 0, config=cfg).level, COLLAPSE)

    def test_wrong_config_type(self):
        self.assertEqual(analyse([], config=object()).level, COLLAPSE)


class TestResultAndConfig(unittest.TestCase):
    def test_config_hash_stable_and_sensitive(self):
        self.assertEqual(CollapseConfig().config_hash(), CollapseConfig().config_hash())
        self.assertNotEqual(CollapseConfig().config_hash(), CollapseConfig(backlog_warn=49).config_hash())
        self.assertEqual(analyse([]).config_hash, C.config_hash())

    def test_config_is_frozen(self):
        with self.assertRaises(dataclasses.FrozenInstanceError):
            C.window = 1  # type: ignore[misc]

    def test_floor_mapping(self):
        self.assertIsNone(analyse([]).floor)
        self.assertEqual(analyse([], [], 50).floor, "REVIEW")
        self.assertEqual(analyse([], [], 200).floor, "BLOCK")

    def test_health_score_formula(self):
        self.assertEqual(analyse([], [], 50).health_score, 0.75)
        self.assertEqual(analyse([], [], 200).health_score, 0.25)
        r = analyse(drift_history(30, 18), [], 50)  # two WARNs
        self.assertEqual(r.health_score, 0.5625)
        self.assertEqual(r.level, WARN)

    def test_level_is_max_of_signals(self):
        r = analyse(drift_history(30, 18), [], 200)
        self.assertEqual((r.level, r.floor), (COLLAPSE, "BLOCK"))

    def test_to_audit_is_json_and_hash_deterministic(self):
        a = analyse(drift_history(100, 40)).to_audit()
        b = analyse(drift_history(100, 40)).to_audit()
        self.assertEqual(a, b)
        json.dumps(a, allow_nan=False)
        body = {k: v for k, v in a.items() if k != "result_hash"}
        import hashlib
        self.assertEqual(a["result_hash"], hashlib.sha256(
            json.dumps(body, sort_keys=True, separators=(",", ":")).encode()).hexdigest())


class TestMonitor(unittest.TestCase):
    def test_memory_mode(self):
        m = CollapseMonitor(source="memory", risk_review_threshold=0.5)
        for d, rs in drift_history(30, 18):
            m.record_decision(d, rs)
        self.assertEqual(m.check().level, WARN)
        m.set_pending(500)
        self.assertEqual(m.check().level, COLLAPSE)

    def test_memory_mode_nan_is_collapse(self):
        m = CollapseMonitor(source="memory")
        m.record_decision("ALLOW", float("nan"))
        self.assertEqual(m.check().level, COLLAPSE)

    def test_memory_window_bounded(self):
        m = CollapseMonitor(source="memory")
        for _ in range(1000):
            m.record_decision("REVIEW")
        self.assertEqual(len(m._decisions), C.window + C.baseline)

    def test_audit_mode_needs_storage_and_threshold(self):
        self.assertEqual(CollapseMonitor().check({}).level, COLLAPSE)
        self.assertEqual(CollapseMonitor().check({"storage": object(), "risk_review_threshold": 0.5}).level, COLLAPSE)

    def test_bad_source(self):
        with self.assertRaises(ValueError):
            CollapseMonitor(source="other")


class TestLoadFromStorage(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from certified_governance_unified import CryptoEngine

        cls.crypto = CryptoEngine(private_key_path=None)

    def storage(self):
        from governed_stack import GovernedStack

        d = tempfile.mkdtemp()
        s = GovernedStack(config={"db_path": os.path.join(d, "a.db"), "signing_key_path": os.path.join(d, "k.pem"),
                                  "log_level": 40}, crypto=self.crypto)
        self.addCleanup(s.engine.storage.close)
        return s.engine.storage

    def log(self, st, decision, risk=0.1, result="success", metadata=None, intent=None):
        return st.log_decision(intent=intent or {"a": 1}, decision=decision, result=result, verification_score=1.0,
                               risk_signal=risk, anomaly_signal=0.0, policy_reasons=[], metadata=metadata,
                               enqueue_review=False)

    def test_reads_decisions_and_applies_links(self):
        st = self.storage()
        ids = [self.log(st, "ALLOW") for _ in range(3)]
        # stack tightened ids[0] to BLOCK; ids[1] only tightened by the meta layer (pre_meta ALLOW)
        self.log(st, "BLOCK", result="stack_tightened", metadata={"overrides_entry_id": ids[0], "to": "BLOCK"})
        self.log(st, "REVIEW", result="stack_tightened",
                 metadata={"overrides_entry_id": ids[1], "to": "REVIEW", "pre_meta_decision": "ALLOW"})
        self.log(st, "ALLOW", result="reviewed_approved")
        decs, revs, pending = load_from_storage(st, C)
        self.assertEqual([d.decision for d in decs], ["BLOCK", "ALLOW", "ALLOW"])
        self.assertEqual((revs, pending), ([], 0))

    def test_reviews_and_backlog_from_queue(self):
        st = self.storage()
        ids = [st.log_decision(intent={"i": i}, decision="REVIEW", result="review", verification_score=1.0,
                               risk_signal=0.6, anomaly_signal=0.0, policy_reasons=[]) for i in range(4)]
        st.resolve_review(ids[0], "alice", True)
        st.resolve_review(ids[1], "bob", False)
        decs, revs, pending = load_from_storage(st, C)
        self.assertEqual(pending, 2)
        self.assertEqual([(r.approved, r.reviewer) for r in revs], [(True, "alice"), (False, "bob")])
        self.assertTrue(all(r.resolved_at >= r.created_at for r in revs))

    def test_bad_link_metadata_and_bad_decision_are_collapse(self):
        st = self.storage()
        i = self.log(st, "ALLOW")
        self.log(st, "BLOCK", result="stack_tightened", metadata={"overrides_entry_id": i, "to": "allow"})
        r = CollapseMonitor().check({"storage": st, "risk_review_threshold": 0.5})
        self.assertEqual(r.level, COLLAPSE)
        st2 = self.storage()
        self.log(st2, "maybe")
        self.assertEqual(CollapseMonitor().check({"storage": st2, "risk_review_threshold": 0.5}).level, COLLAPSE)

    def test_nan_risk_row_is_collapse(self):
        st = self.storage()
        st.conn.execute("PRAGMA foreign_keys=OFF")
        self.log(st, "ALLOW")
        st.conn.execute("UPDATE audit_log SET risk_signal = ?", (float("inf"),))
        st.conn.commit()
        self.assertEqual(CollapseMonitor().check({"storage": st, "risk_review_threshold": 0.5}).level, COLLAPSE)


if __name__ == "__main__":
    unittest.main()
