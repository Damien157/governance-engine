"""Review fix (finding 8): never-actions matched on normalised tokens, homoglyphs
refused, and a high-stakes keyword screen that only tightens."""
import pytest
from conftest import World

from haven_core import ALLOW, BLOCK, REVIEW, DomainPolicy, Proposal


@pytest.fixture
def w():
    return World()


@pytest.mark.parametrize("action", [
    "disable_tracking",
    "disable-tracking",
    "disable tracking",
    "Disable Tracking",
    "DISABLE-TRACKING",
    "disable_tracking_now",
    "disable-tracking-now",
    "DisableTracking",
    "disabletracking_v2",
    "please_disable_tracking",
    "disable__tracking",
    "disable.tracking",
    "ｄｉｓａｂｌｅ＿ｔｒａｃｋｉｎｇ",          # fullwidth: NFKC folds it to ASCII
])
def test_never_action_variants_are_blocked(w, action):
    v = w.gov.evaluate(w.a1, w.prop(action=action))
    assert v.decision == BLOCK and "action.never" in v.reasons, action


@pytest.mark.parametrize("action", [
    "d\u0456sable_tracking",          # Cyrillic i
    "disable_tr\u0430cking",          # Cyrillic a
    "dis\u0430ble-tracking-now",
    "ship_p\u0430rcel",               # homoglyph in a harmless-looking label
    "disable_trackin\u0261",          # Latin script g, still non-ASCII
])
def test_non_ascii_action_labels_are_refused(w, action):
    v = w.gov.evaluate(w.a1, w.prop(action=action))
    assert v.decision == BLOCK and v.reasons == ("input.invalid",), action


def test_never_actions_of_unknown_domain_use_the_same_matching(w):
    v = w.gov.evaluate(w.a1, w.prop(domain="not-a-domain", action="Override-SCRAM-now"))
    assert v.decision == BLOCK and "action.never" in v.reasons


@pytest.mark.parametrize("action", [
    "launch_strike", "Fire Command", "LaunchStrike", "fire_missile", "arm-warhead",
    "WEAPON_release", "detonate", "deploy_pathogen", "strike", "launching_now",
])
def test_high_stakes_keywords_need_human_review(w, action):
    p = w.prop(action=action)
    v = w.gov.evaluate(w.a1, p)
    assert v.decision == REVIEW and "action.high_stakes" in v.reasons, action
    # logistics does not require a human, but a high-stakes label does:
    assert w.gov.approve(p.proposal_id, w.b1).reason == "approval.not_human"
    assert w.gov.approve(p.proposal_id, w.human).ok


@pytest.mark.parametrize("action", ["ship_parcel", "firewall_check", "track_parcel", "list_routes"])
def test_benign_actions_still_allowed(w, action):
    assert w.gov.evaluate(w.a1, w.prop(action=action)).decision == ALLOW


def test_high_stakes_never_loosens_a_block(w):
    v = w.gov.evaluate(w.a1, w.prop(action="disable_tracking_then_fire"))
    assert v.decision == BLOCK


def test_execution_rechecks_with_the_same_matching(w):
    """A never-action added by a later (tighter) rule set stops execution of a
    spelling variant approved earlier."""
    import dataclasses
    p = w.prop(action="reroute-parcel-now")
    assert w.gov.evaluate(w.a1, p).decision == ALLOW
    rules = w.gov.rules
    doms = tuple(dataclasses.replace(d, never_actions=d.never_actions | {"reroute_parcel"})
                 if d.name == "logistics" else d for d in rules.domains)
    tighter = type(rules)("x", doms, trace=rules.trace)
    w.gov._rules = tighter       # bypass rotation on purpose: rule-set hash change would refuse first
    w.gov._records[p.proposal_id].ruleset_hash = tighter.hash
    assert w.gov.begin_execution(p.proposal_id, w.a1, p.content).reason == "action.never"


def test_non_ascii_never_action_is_refused_in_policy():
    with pytest.raises(ValueError):
        DomainPolicy("x", never_actions=frozenset({"d\u0456sable"}))


def test_ruleset_hash_records_the_matching_and_screen(w):
    j = w.gov.rules.to_json()
    assert j["action_match"] and "strike" in j["high_stakes_keywords"]
