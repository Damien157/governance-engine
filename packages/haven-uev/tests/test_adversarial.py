"""Deliberately damaged evidence: each defect must be detected with the
expected failure code. Mirrors the spec's mandatory adversarial list where
today's evidence makes the defect detectable."""
from __future__ import annotations

import base64
import json
import sqlite3
import time

import certified_governance_unified as cg
import pytest
from conftest import ENGINE_INTENT, World, build, resign_from, sql
from haven_uev import AnchorKey, AuditKey, PolicyRegistry, load
from haven_uev.trust import TrustInputError


def _codes(c, cid):
    return set(c[cid]["codes"])


def _index(db, entry_id):
    return [r.id for r in load(db).rows].index(entry_id)


# --- UEV-01 audit chain -------------------------------------------------------

def test_altered_signed_metadata(world: World):
    db = world.copy()
    sql(db, "UPDATE audit_log SET metadata = replace(metadata, 'aoife', 'mallory') WHERE id = ?",
        (world.ids["allow1"],))
    rep, c = world.assess(db)
    assert "AUDIT_HASH_MISMATCH" in _codes(c, "UEV-01")
    assert rep["overall"] == "FAIL"


def test_altered_decision_column(world: World):
    db = world.copy()
    sql(db, "UPDATE audit_log SET decision = 'ALLOW' WHERE id = ?", (world.ids["block"],))
    _, c = world.assess(db)
    assert "AUDIT_HASH_MISMATCH" in _codes(c, "UEV-01")


def test_rewrite_signed_with_an_attacker_key(world: World):
    db = world.copy()
    sql(db, "UPDATE audit_log SET decision = 'ALLOW' WHERE id = ?", (world.ids["block"],))
    resign_from(db, _index(db, world.ids["block"]), cg.CryptoEngine(private_key_path=None))
    _, c = world.assess(db)
    assert "AUDIT_SIGNATURE_INVALID" in _codes(c, "UEV-01")


def test_deleted_middle_row(world: World):
    db = world.copy()
    sql(db, "DELETE FROM audit_log WHERE id = ?", (world.ids["review2"],))
    _, c = world.assess(db)
    assert "AUDIT_SEQUENCE_GAP" in _codes(c, "UEV-01")


def test_wrong_trusted_audit_key(world: World):
    other = cg.CryptoEngine(private_key_path=None)
    _, c = world.assess(audit_keys=[AuditKey.from_pem(other.public_pem)])
    assert "AUDIT_SIGNATURE_INVALID" in _codes(c, "UEV-01")


def test_key_rotation_set_accepts_either_key(world: World):
    other = cg.CryptoEngine(private_key_path=None)
    _, c = world.assess(audit_keys=[AuditKey.from_pem(other.public_pem),
                                    AuditKey.from_pem(world.eng.crypto.public_pem)])
    assert c["UEV-01"]["status"] == "PASS"


def test_removed_cutover_record(world: World):
    db = world.copy()
    sql(db, "DELETE FROM audit_meta")
    _, c = world.assess(db)
    assert "AUDIT_SCHEMA_INVALID" in _codes(c, "UEV-01")


# --- UEV-02 anchor --------------------------------------------------------------

def test_deleted_final_rows_chain_alone_cannot_tell(world: World):
    db = world.copy()
    c2 = sqlite3.connect(db)
    last = c2.execute("SELECT id FROM audit_log ORDER BY timestamp DESC LIMIT 2").fetchall()
    c2.executemany("DELETE FROM audit_log WHERE id = ?", last)
    c2.commit()
    c2.close()
    _, c = world.assess(db)
    assert c["UEV-01"]["status"] == "PASS"          # a valid, shorter chain
    assert "AUDIT_TRUNCATED" in _codes(c, "UEV-02")  # the anchor catches it
    _, c = world.assess(db, anchors=[])
    assert c["UEV-02"]["status"] == "INDETERMINATE"  # without one, never PASS


def test_full_rewrite_with_the_real_audit_key_is_caught_by_the_anchor(world: World):
    db = world.copy()
    sql(db, "UPDATE audit_log SET decision = 'ALLOW' WHERE id = ?", (world.ids["block"],))
    resign_from(db, _index(db, world.ids["block"]), world.eng.crypto)
    _, c = world.assess(db)
    assert c["UEV-01"]["status"] == "PASS"           # key holder can re-sign
    assert "ANCHOR_HEAD_MISMATCH" in _codes(c, "UEV-02")


def test_anchor_signed_by_an_untrusted_key(world: World):
    from governed_stack.anchor_key import AnchorSigningKey
    _, c = world.assess(anchor_keys=[AnchorKey.from_pem(AnchorSigningKey.generate().public_pem)])
    assert "ANCHOR_UNTRUSTED" in _codes(c, "UEV-02")


def test_edited_anchor_record(world: World):
    a = dict(world.sink.read_all()[-1])
    a["row_count"] -= 1
    _, c = world.assess(anchors=[a])
    assert "ANCHOR_SIGNATURE_INVALID" in _codes(c, "UEV-02")


def test_anchor_for_another_chain(world: World):
    _, c = world.assess(expected_chain_id="production-eu")
    assert "ANCHOR_CHAIN_MISMATCH" in _codes(c, "UEV-02")


def test_no_expected_chain_id_is_not_a_pass(world: World):
    _, c = world.assess(expected_chain_id=None)
    assert c["UEV-02"]["status"] == "INDETERMINATE"


def test_unanchored_rows_exact_vs_prefix(world: World):
    world.engine_run()
    world.engine_run()
    _, c = world.assess()
    assert "UNANCHORED_ROWS" in _codes(c, "UEV-02")
    _, c = world.assess(anchor_mode="prefix", max_unanchored_rows=2)
    assert c["UEV-02"]["status"] == "PASS"
    _, c = world.assess(anchor_mode="prefix", max_unanchored_rows=1)
    assert "ANCHOR_STALE" in _codes(c, "UEV-02")
    _, c = world.assess(anchor_mode="prefix", max_unanchored_rows=5, max_unanchored_age_s=60,
                        now=time.time() + 3600)
    assert "ANCHOR_STALE" in _codes(c, "UEV-02")


def test_on_box_anchor_alone_is_not_independent(world: World):
    with open(world.db + ".anchor") as fh:
        local = json.load(fh)
    _, c = world.assess(anchors=[local])
    assert c["UEV-02"]["status"] == "INDETERMINATE"
    db = world.copy()
    sql(db, "DELETE FROM audit_log WHERE id = (SELECT id FROM audit_log ORDER BY timestamp DESC LIMIT 1)")
    _, c = world.assess(db, anchors=[local])
    assert "AUDIT_TRUNCATED" in _codes(c, "UEV-02")


def test_forked_anchor_sequence(world: World):
    a = world.sink.read_all()[-1]
    b = dict(a, chain_head_hash="f" * 64, prev_anchor_sha256="0" * 64)
    from governed_stack.audit_anchor import anchor_payload
    b["signature"] = base64.b64encode(world.anchor_key.sign(anchor_payload(b))).decode()
    _, c = world.assess(anchors=[a, b])
    assert {"ANCHOR_FORK", "ANCHOR_HEAD_MISMATCH"} & _codes(c, "UEV-02")


# --- UEV-05 decision replay ----------------------------------------------------

def test_engine_row_looser_than_its_own_inputs(tmp_path):
    def bad(w: World):
        md = dict(w.row(w.ids["review1"])["metadata"])
        md["decision_inputs"] = dict(md["decision_inputs"], risk_signal=0.995)  # > block
        w.log({"action": "export"}, "ALLOW", md)
    w = build(tmp_path, bad)
    _, c = w.assess()
    assert "DECISION_LOOSER_THAN_RULE" in _codes(c, "UEV-05")


def test_allow_despite_a_block_policy_hint(tmp_path):
    def bad(w: World):
        r = w.row(w.ids["block"])
        w.log(r["intent"], "ALLOW", r["metadata"])
    w = build(tmp_path, bad)
    _, c = w.assess()
    assert "DECISION_LOOSER_THAN_RULE" in _codes(c, "UEV-05")


def test_voucher_input_without_approval_reference(tmp_path):
    def bad(w: World):
        md = dict(w.row(w.ids["allow1"])["metadata"])
        for k in ("approval_voucher_entry_id", "approval_voucher_reviewer",
                  "approval_voucher_jti", "approval_voucher_expires_at"):
            md.pop(k, None)
        w.log({"action": "export"}, "ALLOW", md)
    w = build(tmp_path, bad)
    _, c = w.assess()
    assert "VOUCHER_WITHOUT_APPROVAL" in _codes(c, "UEV-05")


def test_allow_with_no_replayable_inputs_is_indeterminate(tmp_path):
    w = build(tmp_path, lambda w: w.log({"x": 1}, "ALLOW", {"note": "legacy"}))
    _, c = w.assess()
    assert c["UEV-05"]["status"] == "INDETERMINATE"
    assert c["UEV-06"]["status"] == "INDETERMINATE"


# --- UEV-06 policy ---------------------------------------------------------------

def test_policy_substitution_is_detected(tmp_path):
    """The engine ran under thresholds nobody approved (looser review limit)."""
    def bad(w: World):
        md = dict(w.row(w.ids["review1"])["metadata"])
        md["decision_thresholds"] = dict(md["decision_thresholds"], risk_review_threshold=0.95)
        w.log({"action": "export"}, "ALLOW", md)
    w = build(tmp_path, bad)
    _, c = w.assess()
    assert "POLICY_UNKNOWN" in _codes(c, "UEV-06")


def test_engine_thresholds_not_in_registry(world: World):
    doc = world.policy_doc()
    doc["engine_thresholds"][0]["risk_block_threshold"] = 0.5
    _, c = world.assess(policy=PolicyRegistry.from_json(doc))
    assert "POLICY_UNKNOWN" in _codes(c, "UEV-06")


def test_policy_not_in_force_at_decision_time(world: World):
    doc = world.policy_doc()
    doc["engine_thresholds"] = [{"value": doc["engine_thresholds"][0], "valid_from": time.time() + 3600}]
    _, c = world.assess(policy=PolicyRegistry.from_json(doc))
    assert "POLICY_NOT_EFFECTIVE" in _codes(c, "UEV-06")


def test_missing_registry_is_not_a_pass(world: World):
    _, c = world.assess(policy=None)
    assert c["UEV-06"]["status"] == "INDETERMINATE"
    assert c["UEV-10"]["status"] == "INDETERMINATE"  # approver roles come from the registry


# --- UEV-10 approvals ---------------------------------------------------------------

def _forge_allow(w: World, intent, **md_over):
    """A validly signed voucher ALLOW row with chosen approval metadata."""
    md = dict(w.row(w.ids["allow1"])["metadata"])
    md.update(md_over)
    return w.log(intent, "ALLOW", md)


def _fresh_resolved_review(w: World, scope: str) -> str:
    rid = w.review({"action": "export", "scope": scope})
    w.approve(rid)
    return rid


def test_reused_engine_voucher(tmp_path):
    w = build(tmp_path, lambda w: _forge_allow(w, ENGINE_INTENT))
    _, c = w.assess()
    assert "APPROVAL_REUSED" in _codes(c, "UEV-10")


def test_one_review_used_twice_under_different_approval_ids(tmp_path):
    """Single use is judged per review too, not only per approval id."""
    w = build(tmp_path, lambda w: _forge_allow(w, ENGINE_INTENT, approval_voucher_jti="other-id"))
    _, c = w.assess()
    f = [x for x in c["UEV-10"]["findings"] if x["code"] == "APPROVAL_REUSED"]
    assert any("review_entry_id" in x for x in f)


def test_one_approval_id_cited_for_two_reviews(tmp_path):
    """Single use is judged per approval id too."""
    def bad(w: World):
        rid = _fresh_resolved_review(w, "weekly")
        _forge_allow(w, {"action": "export", "scope": "weekly"}, approval_voucher_entry_id=rid)
    w = build(tmp_path, bad)
    _, c = w.assess()
    f = [x for x in c["UEV-10"]["findings"] if x["code"] == "APPROVAL_REUSED"]
    assert any("approval_id" in x for x in f)


def test_approval_overriding_a_block(tmp_path):
    def bad(w: World):
        _forge_allow(w, w.row(w.ids["block"])["intent"], approval_voucher_entry_id=w.ids["block"],
                     approval_voucher_jti="x-block")
    w = build(tmp_path, bad)
    _, c = w.assess()
    assert "APPROVAL_OVERRODE_BLOCK" in _codes(c, "UEV-10")


def test_expired_approval(tmp_path):
    def bad(w: World):
        rid = _fresh_resolved_review(w, "monthly")
        _forge_allow(w, {"action": "export", "scope": "monthly"}, approval_voucher_entry_id=rid,
                     approval_voucher_jti="x-exp", approval_voucher_expires_at=int(time.time()) - 10)
    w = build(tmp_path, bad)
    _, c = w.assess()
    assert _codes(c, "UEV-10") == {"APPROVAL_EXPIRED"}


def test_approval_used_for_a_different_action(tmp_path):
    def bad(w: World):
        rid = _fresh_resolved_review(w, "daily")
        _forge_allow(w, {"action": "export", "scope": "everything"},  # not what was approved
                     approval_voucher_entry_id=rid, approval_voucher_jti="x-intent")
    w = build(tmp_path, bad)
    _, c = w.assess()
    assert "APPROVAL_INTENT_MISMATCH" in _codes(c, "UEV-10")


def test_approval_without_any_resolution(tmp_path):
    def bad(w: World):
        rid = w.review({"action": "export", "scope": "hourly"})  # never resolved
        _forge_allow(w, {"action": "export", "scope": "hourly"}, approval_voucher_entry_id=rid,
                     approval_voucher_jti="x-none")
    w = build(tmp_path, bad)
    _, c = w.assess()
    assert "APPROVAL_INVALID" in _codes(c, "UEV-10")


def test_approval_naming_a_different_reviewer(tmp_path):
    def bad(w: World):
        rid = _fresh_resolved_review(w, "yearly")
        _forge_allow(w, {"action": "export", "scope": "yearly"}, approval_voucher_entry_id=rid,
                     approval_voucher_jti="x-rev", approval_voucher_reviewer="mallory")
    w = build(tmp_path, bad)
    _, c = w.assess()
    assert "APPROVAL_INVALID" in _codes(c, "UEV-10")


def test_unauthorised_approver_role(world: World):
    doc = world.policy_doc()
    doc["approver_roles"] = ["auditor"]
    _, c = world.assess(policy=PolicyRegistry.from_json(doc))
    assert "APPROVAL_UNAUTHORIZED" in _codes(c, "UEV-10")


def test_approver_authority_not_recorded_is_indeterminate(tmp_path):
    def unverified(w: World):
        rid = w.review({"action": "export", "scope": "adhoc"})
        v = w.approve(rid, verified=False)["approval_voucher"]
        w.engine_run({"action": "export", "scope": "adhoc"}, approval_voucher=v)
    w = build(tmp_path, unverified)
    _, c = w.assess()
    assert c["UEV-10"]["status"] == "INDETERMINATE"
    assert any("authority" in m for m in c["UEV-10"]["missing_evidence"])


# --- trust input validation -------------------------------------------------------------

@pytest.mark.parametrize("doc", [
    [], {"unknown": 1}, {"haven_core_context_digests": ["a" * 64]},
    {"engine_thresholds": [{}]}, {"approver_roles": []}, {"approver_roles": "reviewer"},
    {"engine_thresholds": [{"value": {"x": 1}, "valid_from": 5, "valid_until": 1}]},
])
def test_bad_policy_registry_is_refused(doc):
    with pytest.raises(TrustInputError):
        PolicyRegistry.from_json(doc)


def test_bad_keys_are_refused(world: World):
    with pytest.raises(TrustInputError):
        AuditKey.from_pem(world.anchor_key.public_pem)   # EC key as audit key
    with pytest.raises(TrustInputError):
        AnchorKey.from_pem(world.eng.crypto.public_pem)  # RSA key as anchor key
    with pytest.raises(TrustInputError):
        AuditKey.from_pem(b"not a key")


@pytest.mark.parametrize("over", [
    {"anchor_mode": "loose"}, {"max_unanchored_rows": -1}, {"max_unanchored_rows": 3},
    {"anchor_mode": "prefix", "max_unanchored_age_s": 0},
])
def test_bad_trust_settings_are_refused(world: World, over):
    with pytest.raises(TrustInputError):
        world.trust(**over)


# --- UEV-05 rule-version downgrade --------------------------------------------

def _with_rule(w: World, entry_key: str, rule: str):
    md = dict(w.row(w.ids[entry_key])["metadata"])
    md["decision_replay"] = dict(md["decision_replay"], rule=rule)
    return md


def test_v1_row_after_v2_rows_is_a_rule_downgrade(tmp_path):
    """An old engine (or a rollback) still writing v1 rows after v2 rows exist
    would get its softer decisions replayed under v1. It must fail instead."""
    def bad(w: World):
        r = w.row(w.ids["block"])
        w.log(r["intent"], "BLOCK", _with_rule(w, "block", "governance-rule-table/v1"))
    w = build(tmp_path, bad)
    _, c = w.assess()
    assert c["UEV-05"]["status"] == "FAIL"
    assert "RULE_DOWNGRADE" in _codes(c, "UEV-05")


def test_v1_rows_before_v3_rows_are_not_a_downgrade(tmp_path, monkeypatch):
    """The normal upgrade: rows written under v1, then rows under the current rule."""
    w = build(tmp_path, evidence=False)
    blocked = {"action": "shell", "command": "rm -rf /"}
    monkeypatch.setattr(cg, "DECISION_RULE_ID", "governance-rule-table/v1")
    first = w.engine_run(blocked)
    monkeypatch.undo()
    second = w.engine_run(blocked)
    rules = [w.row(e["entry_id"])["metadata"]["decision_replay"]["rule"] for e in (first, second)]
    assert rules == ["governance-rule-table/v1", "governance-rule-table/v4"]
    w.publish_anchor()
    _, c = w.assess()
    assert "RULE_DOWNGRADE" not in _codes(c, "UEV-05")
    assert c["UEV-05"]["status"] == "PASS", c["UEV-05"]
    w.eng.storage.close()


def test_voucher_allow_over_the_v3_ceiling_is_looser(tmp_path):
    """Rule table v3: a vouchered ALLOW whose recorded risk is over the
    recorded ceiling must replay as BLOCK."""
    def bad(w: World):
        r = w.row(w.ids["allow1"])
        md = dict(r["metadata"])
        assert md["decision_replay"]["rule"] == "governance-rule-table/v4"
        ceiling = md["decision_thresholds"]["voucher_risk_ceiling"]
        md["decision_inputs"] = dict(md["decision_inputs"], risk_signal=min(1.0, ceiling + 0.005))
        w.log(r["intent"], "ALLOW", md)
    w = build(tmp_path, bad)
    _, c = w.assess()
    assert "DECISION_LOOSER_THAN_RULE" in _codes(c, "UEV-05")


# --- UEV-05 rule table v4: exposure budgets -------------------------------------

def _budget_rows(w: World, used_last: float, decision_last: str):
    """Two ALLOW rows using 0.004 each of a 0.01 budget, then a third row
    recording ``used_last`` (0.008 is honest) and ``decision_last``. Risk
    0.004 stays under the world's 0.01 review threshold, so only the budget
    can tighten these rows."""
    base = dict(w.row(w.ids["allow1"])["metadata"])
    ws = time.time() - 3600
    for used, decision in ((0.0, "ALLOW"), (0.004, "ALLOW"), (used_last, decision_last)):
        exp = {"key": "agent-x", "window_start": ws, "used": used, "limit": 0.01, "on_exceed": "BLOCK"}
        inputs = dict(base["decision_inputs"], risk_signal=0.004, exposure=exp, voucher=False,
                      policy_hint="ALLOW")
        md = dict(base, decision_inputs=inputs,
                  decision_replay={"rule": "governance-rule-table/v4", "engine": decision, "replay": decision})
        md.pop("approval_voucher_entry_id", None)
        w.log({"action": "pay"}, decision, md)


def test_honest_budget_rows_pass(tmp_path):
    w = build(tmp_path, lambda w: _budget_rows(w, used_last=0.008, decision_last="BLOCK"))
    _, c = w.assess()
    assert "DECISION_LOOSER_THAN_RULE" not in _codes(c, "UEV-05")
    assert not c["UEV-05"]["stats"].get("exposure_mismatch_ids")


def test_budget_undercount_is_caught_by_recomputation(tmp_path):
    """The third row claims used=0.0 and ALLOW; the signed log shows 0.008
    used, so 0.008 + 0.004 > 0.01 and the rule gives BLOCK."""
    w = build(tmp_path, lambda w: _budget_rows(w, used_last=0.0, decision_last="ALLOW"))
    _, c = w.assess()
    assert c["UEV-05"]["status"] == "FAIL"
    assert "DECISION_LOOSER_THAN_RULE" in _codes(c, "UEV-05")
    assert c["UEV-05"]["stats"].get("exposure_mismatch_ids")
