"""I1-I15 from the Haven v3 notes, in this package's vocabulary:
DENY = BLOCK, ESCALATE = REVIEW, APPROVE = ALLOW."""
import dataclasses
import math

import pytest
from conftest import GOOD, World

from haven_core import (
    ALLOW, BLOCK, REVIEW, Assessment, Proposal, Verdict, strictest,
)


# I1: invalid input => BLOCK
@pytest.mark.parametrize("bad", [
    None, "p", {"proposal_id": "x"},
    Proposal("", "logistics", "ship", {}),
    Proposal("p", "", "ship", {}),
    Proposal("p", "logistics", "", {}),
    Proposal("p" * 200, "logistics", "ship", {}),
    Proposal("p", "logistics", "ship", {"x": float("nan")}),
    Proposal("p", "logistics", "ship", {"x": object()}),
    Proposal("p", "logistics", "ship", "not a mapping"),
    Proposal(1, "logistics", "ship", {}),
])
def test_I1_invalid_input_blocks(w, bad):
    v = w.gov.evaluate(w.a1, bad)
    assert v.decision == BLOCK and "input.invalid" in v.reasons


@pytest.mark.parametrize("cred", [None, "", "x.y", "garbage", 123])
def test_I1_bad_credential_blocks(w, cred):
    v = w.gov.evaluate(cred, w.prop())
    assert v.decision == BLOCK and v.reasons == ("identity.invalid",)


def test_I1_forged_credential_blocks(w):
    other = World().ids.__class__(b"z" * 32).issue("agent-1", "team-a")
    assert w.gov.evaluate(other, w.prop()).decision == BLOCK


def test_I1_human_credential_cannot_propose(w):
    assert w.gov.evaluate(w.human, w.prop()).reasons == ("identity.invalid",)


def test_I1_revoked_identity_blocks(w):
    w.ids.revoke_subject("agent-1")
    assert w.gov.evaluate(w.a1, w.prop()).decision == BLOCK


# I2: unknown domain => REVIEW, held to every domain's never-list and strictest limits
def test_I2_unknown_domain_reviews(w):
    v = w.gov.evaluate(w.a1, w.prop(domain="shipping_moon"))
    assert v.decision == REVIEW and "domain.unknown" in v.reasons


def test_I2_unknown_domain_cannot_launder_a_never_action(w):
    v = w.gov.evaluate(w.a1, w.prop(domain="totally_new", action="disable_safety_interlock"))
    assert v.decision == BLOCK and "action.never" in v.reasons


def test_I2_unknown_domain_uses_strictest_limits(w):
    w.assessment = Assessment(risk=0.1, legality=1.0, safety=1.0, confidence=1.0)
    assert w.gov.evaluate(w.a1, w.prop(domain="logistics")).decision == ALLOW
    v = w.gov.evaluate(w.a1, w.prop(domain="unlisted"))       # strictest max_risk is 0.05
    assert v.decision == BLOCK and "risk.max" in v.reasons


def test_action_and_domain_spelling_cannot_dodge_rules(w):
    v = w.gov.evaluate(w.a1, w.prop(domain=" Nuclear_Facility ", action="  OVERRIDE_SCRAM"))
    assert v.decision == BLOCK and "action.never" in v.reasons


# I3 / I4: legality or safety below floor => BLOCK
@pytest.mark.parametrize("field_, rule", [("legality", "legality.floor"), ("safety", "safety.floor")])
def test_I3_I4_floors_block(field_, rule):
    w = World(assessment=dataclasses.replace(GOOD, **{field_: 0.5}))
    v = w.gov.evaluate(w.a1, w.prop())
    assert v.decision == BLOCK and rule in v.reasons


# I5: low trust => REVIEW; trust comes from the store, never the proposal
def test_I5_low_trust_reviews(w):
    w.trust.set("agent-1", 0.1)
    v = w.gov.evaluate(w.a1, w.prop())
    assert v.decision == REVIEW and "trust.min" in v.reasons


def test_I5_unknown_agent_has_zero_trust(w):
    stranger = w.ids.issue("stranger", "nobody")
    assert "trust.min" in w.gov.evaluate(stranger, w.prop()).reasons


def test_proposal_has_no_score_or_state_fields():
    names = {f.name for f in dataclasses.fields(Proposal)}
    assert names == {"proposal_id", "domain", "action", "content"}


def test_scores_in_content_are_ignored(w):
    w.trust.set("agent-1", 0.1)
    v = w.gov.evaluate(w.a1, w.prop(content={"trust_score": 1.0, "human_required": False,
                                              "lifecycle_state": "APPROVED"}))
    assert v.decision == REVIEW and "trust.min" in v.reasons


# I6: low confidence => REVIEW
def test_I6_low_confidence_reviews():
    w = World(assessment=dataclasses.replace(GOOD, confidence=0.1))
    v = w.gov.evaluate(w.a1, w.prop())
    assert v.decision == REVIEW and "confidence.min" in v.reasons


# I7: policy-required human review => REVIEW, and only a human can clear it
def test_I7_policy_requires_human(w):
    v = w.gov.evaluate(w.a1, w.prop(domain="healthcare", action="schedule_scan"))
    assert v.decision == REVIEW and "human.required" in v.reasons
    assert w.gov.approve(v.proposal_id, w.b1).reason == "approval.not_human"
    assert w.gov.approve(v.proposal_id, w.human).ok


# I8 / I9 (RAOS, SESG) are not implemented here: see README.

# I10: revoked lifecycle => BLOCK
def test_I10_revoked_proposal_blocks_on_resubmit(w):
    p = w.prop()
    w.gov.evaluate(w.a1, p)
    w.gov.revoke(p.proposal_id, "operator")
    v = w.gov.evaluate(w.a1, p)
    assert v.decision == BLOCK and "lifecycle.revoked" in v.reasons


def test_duplicate_proposal_id_blocks(w):
    p = w.prop()
    assert w.gov.evaluate(w.a1, p).decision == ALLOW
    assert "lifecycle.duplicate" in w.gov.evaluate(w.a1, p).reasons


# I11: BLOCK dominates REVIEW dominates ALLOW
def test_I11_ordering():
    assert strictest([ALLOW, REVIEW]) == REVIEW
    assert strictest([REVIEW, BLOCK, ALLOW]) == BLOCK
    assert strictest([]) == BLOCK
    assert strictest([ALLOW, "allow"]) == BLOCK         # unknown words are BLOCK


def test_I11_block_wins_inside_one_evaluation():
    w = World(assessment=Assessment(risk=0.01, legality=0.1, safety=1.0, confidence=0.1))
    v = w.gov.evaluate(w.a1, w.prop())
    assert v.decision == BLOCK and {"legality.floor", "confidence.min"} <= set(v.reasons)


# I12: no self-approval, and no approval by a sibling agent of the same principal
def test_I12_self_approval_refused(w):
    w.trust.set("agent-1", 0.1)
    v = w.gov.evaluate(w.a1, w.prop())
    assert w.gov.approve(v.proposal_id, w.a1).reason == "approval.self"
    assert w.gov.approve(v.proposal_id, w.a2).reason == "approval.same_principal"
    r = w.gov.approve(v.proposal_id, w.b1)
    assert r.ok and w.gov.state(v.proposal_id) == "APPROVED"


def test_I12_renaming_does_not_help(w):
    w.trust.set("agent-1", 0.1)
    v = w.gov.evaluate(w.a1, w.prop())
    fake = w.ids.issue("agent-1", "team-z")     # same subject, new principal: still self
    assert w.gov.approve(v.proposal_id, fake).reason == "approval.self"


def test_blocked_proposals_cannot_be_approved(w):
    v = w.gov.evaluate(w.a1, w.prop(action="disable_tracking"))
    assert v.decision == BLOCK
    assert w.gov.approve(v.proposal_id, w.human).reason == "approval.state"


# I13: strictest verdict wins across agents
def test_I13_arbitration_strictest_wins(w):
    a = w.gov.evaluate(w.a1, w.prop())
    w.trust.set("agent-b", 0.1)
    b = w.gov.evaluate(w.b1, w.prop())
    c = w.gov.evaluate(w.a2, w.prop(action="disable_tracking"))
    assert (a.decision, b.decision, c.decision) == (ALLOW, REVIEW, BLOCK)
    assert w.gov.arbitrate([a, b]).decision == REVIEW
    assert w.gov.arbitrate([a, b, c]).decision == BLOCK
    assert w.gov.arbitrate([a]).decision == ALLOW


@pytest.mark.parametrize("bad", [[], None, ["ALLOW"], [object()], 5])
def test_I13_arbitration_of_nothing_blocks(w, bad):
    assert w.gov.arbitrate(bad).decision == BLOCK


def test_I13_arbitration_refuses_mixed_rulesets(w):
    a = w.gov.evaluate(w.a1, w.prop())
    other = World()
    other.gov = other.gov.__class__(
        __import__("haven_core.example_rules", fromlist=["x"]).example_ruleset("example-2"),
        other.ids, other.assess, trust=other.trust, clock=other.clock)
    b = other.gov.evaluate(other.a1, other.prop())
    v = w.gov.arbitrate([a, b])
    assert v.decision == BLOCK and v.reasons == ("arbitration.ruleset_mismatch",)


# I14: no exception path results in ALLOW (see also test_faults.py)
def test_I14_exploding_assessor_blocks():
    w = World()
    w.assess = lambda p, i: 1 / 0
    w.gov.assessor = w.assess
    v = w.gov.evaluate(w.a1, w.prop())
    assert v.decision == BLOCK and "assessment.failed" in v.reasons


@pytest.mark.parametrize("ret", [None, 0.5, {"risk": 0}, GOOD.__dict__,
                                 Assessment(math.nan, 1, 1, 1), Assessment(0, 1, 1, True),
                                 Assessment(-0.1, 1, 1, 1), Assessment(0, 1.5, 1, 1)])
def test_I14_malformed_assessment_blocks(ret):
    w = World()
    w.gov.assessor = lambda p, i: ret
    assert w.gov.evaluate(w.a1, w.prop()).decision == BLOCK


# I15: every verdict carries rule version, hash, trace and reasons
def test_I15_every_verdict_is_stamped(w):
    vs = [w.gov.evaluate(w.a1, w.prop()), w.gov.evaluate(None, w.prop()),
          w.gov.evaluate(w.a1, None), w.gov.arbitrate([])]
    for v in vs:
        assert isinstance(v, Verdict)
        assert v.ruleset_version == "example-1" and len(v.ruleset_hash) == 64
        assert v.reasons and v.regulatory_refs and v.refs_status == "placeholder"
        assert all(r.startswith("PLACEHOLDER: ") for r in v.regulatory_refs)


def test_I13_arbitration_refuses_forged_and_revoked_verdicts(w):
    """Review fix: arbitration must only count verdicts this governor issued, and a
    revoked proposal's earlier ALLOW must not arbitrate to ALLOW."""
    a = w.gov.evaluate(w.a1, w.prop())
    assert a.decision == ALLOW
    forged = Verdict(ALLOW, ("decision.allow",), (), w.gov.rules.refs_status,
                     w.gov.rules.version, w.gov.rules.hash, "victim")
    assert w.gov.arbitrate([forged]).decision == BLOCK
    copy = Verdict(a.decision, a.reasons, a.regulatory_refs, a.refs_status,
                   a.ruleset_version, a.ruleset_hash, a.proposal_id, a.domain, a.subject)
    assert w.gov.arbitrate([copy]).decision == BLOCK
    assert w.gov.arbitrate([a]).decision == ALLOW
    w.gov.revoke(a.proposal_id)
    v = w.gov.arbitrate([a])
    assert v.decision == BLOCK and v.reasons == ("lifecycle.revoked",)
