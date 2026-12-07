import dataclasses
import random

import pytest
from conftest import GOOD, World

from haven_core import (
    ALLOW, BLOCK, REVIEW, RULE_IDS, Assessment, DomainPolicy, DynamicEnvelope, RuleSet,
)
from haven_core.example_rules import _TRACE, example_ruleset


# ---------- Lifecycle ----------

def test_full_happy_path(w):
    p = w.prop()
    assert w.gov.evaluate(w.a1, p).decision == ALLOW
    assert w.gov.begin_execution(p.proposal_id, w.a1, p.content).ok
    assert w.gov.checkpoint(p.proposal_id).ok
    assert w.gov.complete(p.proposal_id, w.a1).state == "COMPLETED"
    assert not w.gov.checkpoint(p.proposal_id).ok


def test_revoke_mid_flight_stops_next_checkpoint(w):
    p = w.prop()
    w.gov.evaluate(w.a1, p)
    w.gov.begin_execution(p.proposal_id, w.a1, p.content)
    assert w.gov.checkpoint(p.proposal_id).ok
    assert w.gov.revoke(p.proposal_id, "incident").ok
    r = w.gov.checkpoint(p.proposal_id)
    assert not r.ok and r.reason == "lifecycle.revoked"
    assert not w.gov.complete(p.proposal_id, w.a1).ok


def test_content_swap_refused(w):
    p = w.prop(content={"to": "warehouse-1"})
    w.gov.evaluate(w.a1, p)
    r = w.gov.begin_execution(p.proposal_id, w.a1, {"to": "warehouse-666"})
    assert not r.ok and r.reason == "execution.refused"


def test_only_proposer_can_execute(w):
    p = w.prop()
    w.gov.evaluate(w.a1, p)
    assert w.gov.begin_execution(p.proposal_id, w.b1, p.content).reason == "identity.invalid"


def test_review_must_be_approved_before_execution(w):
    w.trust.set("agent-1", 0.1)
    p = w.prop()
    assert w.gov.evaluate(w.a1, p).decision == REVIEW
    assert not w.gov.begin_execution(p.proposal_id, w.a1, p.content).ok
    assert w.gov.approve(p.proposal_id, w.human).ok
    assert w.gov.begin_execution(p.proposal_id, w.a1, p.content).ok


def test_approval_expires(w):
    p = w.prop()
    w.gov.evaluate(w.a1, p)
    w.clock.t += 301
    assert w.gov.begin_execution(p.proposal_id, w.a1, p.content).reason == "execution.refused"


def test_clock_rollback_does_not_extend_approval(w):
    p = w.prop()
    w.clock.t = 100
    w.gov.evaluate(w.a1, p)
    w.clock.t = 500
    w.gov.checkpoint("nothing")              # governor sees t = 500
    w.clock.t = 101                          # clock jumps back
    assert not w.gov.begin_execution(p.proposal_id, w.a1, p.content).ok


def test_rejected_and_completed_are_terminal(w):
    p = w.prop(action="disable_tracking")
    assert w.gov.evaluate(w.a1, p).decision == BLOCK
    assert w.gov.state(p.proposal_id) == "REJECTED"
    assert not w.gov.revoke(p.proposal_id).ok
    assert not w.gov.begin_execution(p.proposal_id, w.a1, p.content).ok


def test_history_is_recorded(w):
    p = w.prop()
    w.gov.evaluate(w.a1, p)
    w.gov.begin_execution(p.proposal_id, w.a1, p.content)
    w.gov.revoke(p.proposal_id, "x")
    states = [s for _, s, _ in w.gov._records[p.proposal_id].history]
    assert states == ["APPROVED", "EXECUTING", "REVOKED"]


# ---------- Dynamic envelope ----------

def test_incident_tightens_immediately(w):
    w.assessment = Assessment(risk=0.4, legality=1.0, safety=1.0, confidence=1.0)
    assert w.gov.evaluate(w.a1, w.prop()).decision == ALLOW
    w.gov.envelope.record_incident("logistics", 0.5)
    v = w.gov.evaluate(w.a1, w.prop())
    assert v.decision == BLOCK and "risk.max" in v.reasons and "envelope.tightened" in v.reasons


def test_envelope_relaxes_slowly_and_capped(w):
    env = w.gov.envelope
    env.record_incident("logistics", 1.0)
    w.clock.t += 10**9                      # one huge gap credits at most max_recovery_dt
    w.gov.evaluate(w.a1, w.prop())
    assert env.stress("logistics") > 0.5


def test_threat_level_floors_every_domain(w):
    w.gov.envelope.set_threat(0.9)
    v = w.gov.evaluate(w.a1, w.prop())
    assert v.decision != ALLOW and "envelope.tightened" in v.reasons


def test_unknown_domain_inherits_highest_stress(w):
    w.gov.envelope.record_incident("nuclear_facility", 0.8)
    assert w.gov._limits(w.gov._unknown)[1] == pytest.approx(0.8)


def test_tighten_is_never_looser_than_static_fuzz():
    rng = random.Random(1)
    for _ in range(5000):
        p = DomainPolicy("d", never_actions=frozenset({"x"}), human_required=rng.random() < 0.5,
                         max_risk=rng.random(), legality_floor=rng.random(), safety_floor=rng.random(),
                         min_trust=rng.random(), min_confidence=rng.random())
        t = rng.random()
        q = DynamicEnvelope.tighten(p, t)
        assert q.max_risk <= p.max_risk and q.legality_floor >= p.legality_floor
        assert q.safety_floor >= p.safety_floor and q.min_trust >= p.min_trust
        assert q.min_confidence >= p.min_confidence and q.never_actions == p.never_actions
        assert q.human_required or not p.human_required
        assert DynamicEnvelope.tighten(p, 0.0) == p


@pytest.mark.parametrize("bad", [-0.1, 1.1, float("nan"), True, "0.5"])
def test_envelope_rejects_bad_values(bad):
    env = DynamicEnvelope()
    with pytest.raises(ValueError):
        env.record_incident("x", bad)
    with pytest.raises(ValueError):
        env.set_threat(bad)


# ---------- Rule sets and trace ----------

def test_hash_is_stable_and_order_independent():
    a = example_ruleset()
    b = RuleSet("example-1", tuple(reversed(a.domains)), dict(reversed(list(_TRACE.items()))))
    assert a.hash == b.hash


def test_any_change_changes_the_hash():
    base = example_ruleset()
    d0 = base.domains[0]
    variants = [
        RuleSet("example-2", base.domains, _TRACE),
        RuleSet(base.version, (dataclasses.replace(d0, max_risk=d0.max_risk + 0.01),) + base.domains[1:], _TRACE),
        RuleSet(base.version, base.domains, {**_TRACE, "risk.max": ("other",)}),
        RuleSet(base.version, base.domains, _TRACE, refs_status="reviewed"),
    ]
    assert len({v.hash for v in variants} | {base.hash}) == len(variants) + 1


def test_trace_must_cover_every_rule_exactly():
    with pytest.raises(ValueError):
        RuleSet("v", example_ruleset().domains, {k: v for k, v in _TRACE.items() if k != "risk.max"})
    with pytest.raises(ValueError):
        RuleSet("v", example_ruleset().domains, {**_TRACE, "made.up": ("x",)})


@pytest.mark.parametrize("kw", [dict(max_risk=1.5), dict(min_trust=float("nan")), dict(safety_floor=True),
                                dict(human_required=1), dict(name=""), dict(never_actions={""})])
def test_bad_domain_policy_rejected(kw):
    with pytest.raises(ValueError):
        DomainPolicy(**{"name": "d", **kw})


def test_duplicate_or_reserved_domain_names_rejected():
    d = DomainPolicy("x")
    with pytest.raises(ValueError):
        RuleSet("v", (d, DomainPolicy("X")), _TRACE)
    with pytest.raises(ValueError):
        RuleSet("v", (DomainPolicy("unknown"),), _TRACE)


def test_rules_are_immutable():
    r = example_ruleset()
    with pytest.raises(Exception):
        r.trace["risk.max"] = ("x",)
    with pytest.raises(Exception):
        r.version = "x"


def test_every_rule_id_is_reachable_in_trace():
    assert set(example_ruleset().trace) == set(RULE_IDS)


def test_new_ruleset_invalidates_old_approvals(w):
    p = w.prop()
    w.gov.evaluate(w.a1, p)
    assert w.gov.rotate_rules(example_ruleset("example-2")).ok   # same limits, new version
    assert w.gov.begin_execution(p.proposal_id, w.a1, p.content).reason == "execution.refused"


def test_unknown_domain_policy_follows_a_swapped_rule_set(w):
    """Review fix: after an in-place rule swap, unknown domains must be held to the
    strictest limits of the NEW rule set, not the one the governor was built with."""
    import dataclasses
    strict = example_ruleset("example-strict")
    strict = type(strict)("example-strict",
                          tuple(dataclasses.replace(d, max_risk=0.001) for d in strict.domains),
                          trace=strict.trace)
    assert w.gov.rotate_rules(strict).ok
    w.gov.assessor = lambda p, i: Assessment(risk=0.01, legality=1.0, safety=1.0, confidence=1.0)
    v = w.gov.evaluate(w.a1, w.prop(domain="not-a-domain"))
    assert v.decision == BLOCK and "risk.max" in v.reasons


# ---- Review fix (finding 7): rules cannot be loosened ---------------------

def _variant(version, **changes):
    """example_ruleset with one domain's field(s) changed."""
    import dataclasses
    base = example_ruleset(version)
    dom = changes.pop("domain", "logistics")
    doms = tuple(dataclasses.replace(d, **changes) if d.name == dom else d for d in base.domains)
    return type(base)(version, doms, trace=base.trace)


def test_rules_attribute_is_read_only(w):
    looser = _variant("loose", max_risk=1.0, legality_floor=0.0, safety_floor=0.0)
    with pytest.raises(AttributeError):
        w.gov.rules = looser
    assert w.gov.rules.version == "example-1"


@pytest.mark.parametrize("change", [
    {"max_risk": 0.9},
    {"legality_floor": 0.1},
    {"safety_floor": 0.1},
    {"min_trust": 0.0},
    {"min_confidence": 0.0},
    {"domain": "healthcare", "human_required": False},
    {"never_actions": frozenset()},
])
def test_looser_rotation_is_refused_and_changes_nothing(w, change):
    before = w.gov.rules.hash
    r = w.gov.rotate_rules(_variant("loose", **change))
    assert not r.ok and w.gov.rules.hash == before


def test_rotation_that_drops_a_strict_domain_is_refused(w):
    """Dropping nuclear_facility makes it 'unknown', judged by the new strictest-of-all,
    which is looser than nuclear_facility was."""
    import dataclasses
    base = example_ruleset("x")
    doms = tuple(d for d in base.domains if d.name != "nuclear_facility")
    assert not w.gov.rotate_rules(type(base)("x", doms, trace=base.trace)).ok


def test_rotation_that_adds_a_domain_looser_than_unknown_is_refused(w):
    base = example_ruleset("x")
    new = DomainPolicy("weapons", human_required=False, max_risk=0.9, legality_floor=0.1,
                       safety_floor=0.1, min_trust=0.0, min_confidence=0.0)
    assert not w.gov.rotate_rules(type(base)("x", base.domains + (new,), trace=base.trace)).ok
    v = w.gov.evaluate(w.a1, w.prop(domain="weapons"))
    assert v.decision != ALLOW


def test_tighter_rotation_is_accepted_and_used(w):
    r = w.gov.rotate_rules(_variant("tight", max_risk=0.001))
    assert r.ok and w.gov.rules.version == "tight"
    w.assessment = Assessment(risk=0.01, legality=1.0, safety=1.0, confidence=1.0)
    v = w.gov.evaluate(w.a1, w.prop())
    assert v.decision == BLOCK and "risk.max" in v.reasons


@pytest.mark.parametrize("bad", [None, "rules", object()])
def test_rotation_to_a_non_ruleset_is_refused(w, bad):
    assert not w.gov.rotate_rules(bad).ok and w.gov.rules.version == "example-1"
