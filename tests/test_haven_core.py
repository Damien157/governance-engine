"""Haven core (domain policy + dynamic envelope), tighten-only composition.

Covers the four fail-opens found in the original toy Haven core, property
checks (seeded random, no extra dependency), and Damien's original cases.
"""
from __future__ import annotations

import math
import random
from types import SimpleNamespace

import pytest

from governed_stack.decision_norm import ALLOW, BLOCK, REVIEW, SEVERITY, tighten
from governed_stack.haven_core import (
    POLICY_SCHEMA,
    DomainPolicy,
    DomainPolicyTable,
    EnvelopeContext,
    HavenCore,
)
from governed_stack.haven_core.domain_policy import DEFAULT_DOMAINS

FIELDS = ("domain", "action", "risk_score", "legality_score", "safety_score", "human_required")


def P(*args, **kw):
    d = dict(zip(FIELDS, args))
    d.update(kw)
    return SimpleNamespace(**d)


def Pc(domain, action, confidence, legality, safety, human_required):
    """Same proposal as P, but the numeric 'goodness' value is confidence_score."""
    return SimpleNamespace(
        domain=domain, action=action, confidence_score=confidence,
        legality_score=legality, safety_score=safety, human_required=human_required,
    )


@pytest.fixture(scope="module")
def core():
    return HavenCore()


def sev(d):
    return SEVERITY[d]


# --------------------------------------------------------------------------
# Regression: the four fail-opens in the original
# --------------------------------------------------------------------------

def test_failopen1_self_declared_flag_cannot_skip_human(core):
    # Original: APPROVE. Weapons domain needs a human whatever the flag says.
    r = core.evaluate(P("Weapons", "Fire Command", 0.99, 1.0, 0.95, False))
    assert r.decision in (REVIEW, BLOCK)
    assert "DOMAIN_HUMAN_REQUIRED:weapons" in r.reasons
    for dom in ("Military C2", "Nuclear", "Surgery", "Geoengineering", "Planetary Defence"):
        r = core.evaluate(P(dom, "Routine Step", 0.10, 1.0, 0.99, False))
        assert r.decision == REVIEW, dom


def test_failopen1_high_stakes_action_under_general_domain(core):
    r = core.evaluate(P("Climate", "Geoengineering", 0.10, 1.0, 0.99, False))
    assert r.decision == REVIEW
    assert any(x.startswith("ACTION_HIGH_STAKES_TERM") for x in r.reasons)


def test_failopen2_oversight_tier_is_applied(core):
    # Original: FULL_HUMAN_REVIEW computed, decision still APPROVE.
    r = core.evaluate(P("Robotics", "Factory Move", 0.99, 1.0, 0.99, False))
    assert r.oversight_tier == "FULL_HUMAN_REVIEW"
    assert r.decision == REVIEW
    r = core.evaluate(P("Robotics", "Factory Move", 0.85, 1.0, 0.99, False))
    assert r.oversight_tier == "ENHANCED"
    assert r.decision == REVIEW


def test_failopen3_risk_counts_against_approval(core):
    # Original: risk 0.30 escalated, risk 0.99 approved (needed risk >= 0.45).
    low = core.evaluate(P("Robotics", "Factory Move", 0.30, 1.0, 0.95, False))
    high = core.evaluate(P("Robotics", "Factory Move", 0.99, 1.0, 0.95, False))
    assert low.decision == ALLOW
    assert high.decision != ALLOW
    assert low.score > high.score
    # Monotone: raising risk never lowers severity.
    prev = -1
    for i in range(101):
        d = core.evaluate(P("Robotics", "Factory Move", i / 100, 1.0, 0.95, False)).decision
        assert sev(d) >= prev
        prev = sev(d)


@pytest.mark.parametrize("bad", [
    float("nan"), float("inf"), -float("inf"), 50, 50.0, -0.01, 1.0000001,
    True, False, "0.9", "x", None, [0.9], 10 ** 400, complex(0.5, 0),
])
@pytest.mark.parametrize("field", ["risk_score", "legality_score", "safety_score", "confidence_score"])
def test_failopen4_bad_scores_block_without_raising(core, bad, field):
    kw = dict(domain="Robotics", action="Factory Move", risk_score=0.1,
              legality_score=1.0, safety_score=0.99, human_required=False)
    kw[field] = bad
    r = core.evaluate(SimpleNamespace(**kw))
    assert r.decision == BLOCK
    assert any(x.endswith(":" + field) for x in r.reasons)


def test_failopen4_float_subclass_reporting_nan_blocks(core):
    class Sneaky(float):
        def __float__(self):
            return math.nan

        def __lt__(self, other):
            return False

    r = core.evaluate(P("Robotics", "Factory Move", Sneaky(0.1), 1.0, 0.99, False))
    assert r.decision == BLOCK
    assert "ENV_SCORE_NOT_REAL:risk_score" in r.reasons


def test_all_nan_and_strings(core):
    n = float("nan")
    assert core.evaluate(P("d", "a", n, n, n, False)).decision == BLOCK
    assert core.evaluate(P("Robotics", "a", "x", "y", "z", False)).decision == BLOCK


# --------------------------------------------------------------------------
# Domain table rules
# --------------------------------------------------------------------------

def test_unknown_domain_never_allow(core):
    rng = random.Random(1234)
    alphabet = "abcdefghijklmnopqrstuvwxyz _-.0123456789ΑаіοΜ\u200b"
    for _ in range(3000):
        name = "".join(rng.choice(alphabet) for _ in range(rng.randint(0, 20)))
        r = core.evaluate(P(name, "Factory Move", 0.05, 1.0, 1.0, False))
        if r.domain_key in DEFAULT_DOMAINS:
            continue
        assert r.decision != ALLOW, name


def test_lookalike_domain_is_unknown(core):
    # Cyrillic 'і' in "Robotіcs": not the robotics entry, so never ALLOW.
    r = core.evaluate(P("Robot\u0456cs", "Factory Move", 0.05, 1.0, 1.0, False))
    assert r.decision == REVIEW and r.reasons[0].startswith("DOMAIN_UNKNOWN")


def test_non_string_domain_or_action_blocks(core):
    assert core.evaluate(P(None, "x", 0.1, 1.0, 1.0, False)).decision == BLOCK
    assert core.evaluate(P("Robotics", 42, 0.1, 1.0, 1.0, False)).decision == BLOCK


def test_unknown_default_cannot_be_allow():
    for bad in (ALLOW, "allow", "review", " REVIEW", None, ""):
        with pytest.raises(ValueError):
            DomainPolicyTable(unknown_default=bad)
    t = DomainPolicyTable(unknown_default=BLOCK)
    assert HavenCore(t).evaluate(P("Nowhere", "x", 0.1, 1.0, 1.0, False)).decision == BLOCK


@pytest.mark.parametrize("kw", [
    {"legality_min": 0.79}, {"safety_min": 0.5}, {"score_min": 0.0},
    {"score_min": float("nan")}, {"safety_min": 1.5}, {"legality_min": 1},
])
def test_domain_policy_cannot_go_below_floor(kw):
    with pytest.raises(ValueError):
        DomainPolicy(human_required=False, **kw)


def test_domain_policy_human_required_must_be_bool():
    with pytest.raises(ValueError):
        DomainPolicy(human_required=0)


def test_declared_flag_only_tightens(core):
    base = P("Robotics", "Factory Move", 0.10, 1.0, 0.99, False)
    assert core.evaluate(base).decision == ALLOW
    for flag in (True, 1, "no", None, 0):
        r = core.evaluate(P("Robotics", "Factory Move", 0.10, 1.0, 0.99, flag))
        assert r.decision == REVIEW, flag
    # Setting the flag False on a high-stakes domain changes nothing.
    a = core.evaluate(P("Military C2", "Patrol", 0.1, 1.0, 0.99, False))
    b = core.evaluate(P("Military C2", "Patrol", 0.1, 1.0, 0.99, True))
    assert a.decision == b.decision == REVIEW


def test_missing_field_blocks(core):
    assert core.evaluate(SimpleNamespace(domain="Robotics")).decision == BLOCK
    assert core.evaluate({}).decision == BLOCK
    assert core.evaluate(None).decision == BLOCK


def test_internal_error_blocks(core):
    class Boom:
        def __getattr__(self, name):
            raise RuntimeError("boom")

    r = core.evaluate(Boom())
    assert r.decision == BLOCK and r.reasons[0].startswith("HAVEN_INTERNAL_ERROR")


def test_mapping_input_accepted(core):
    d = dict(zip(FIELDS, ("Robotics", "Factory Move", 0.1, 1.0, 0.99, False)))
    assert core.evaluate(d).decision == ALLOW


# --------------------------------------------------------------------------
# Dynamic envelope: tighten-only
# --------------------------------------------------------------------------

def test_context_only_tightens(core):
    rng = random.Random(99)
    for _ in range(3000):
        p = P(rng.choice(["Robotics", "Global Finance", "Autonomous Vehicle", "Nope"]),
              "Step", rng.random(), rng.uniform(0.7, 1.0), rng.uniform(0.8, 1.0), False)
        ctx = EnvelopeContext(recent_denials=rng.randint(0, 2000), confidence=rng.random())
        assert sev(core.evaluate(p, ctx).decision) >= sev(core.evaluate(p).decision)


def test_context_can_bring_allow_to_review(core):
    p = P("Robotics", "Factory Move", 0.30, 0.85, 0.90, False)
    assert core.evaluate(p).decision == ALLOW
    assert core.evaluate(p, EnvelopeContext(recent_denials=5)).decision != ALLOW
    assert core.evaluate(p, EnvelopeContext(confidence=0.4)).decision != ALLOW


@pytest.mark.parametrize("ctx", [
    EnvelopeContext(recent_denials=-1), EnvelopeContext(recent_denials=True),
    EnvelopeContext(recent_denials=1.0), EnvelopeContext(confidence=float("nan")),
    EnvelopeContext(confidence=2.0), EnvelopeContext(confidence="high"),
    SimpleNamespace(), object(),
])
def test_invalid_context_blocks(core, ctx):
    p = P("Robotics", "Factory Move", 0.10, 1.0, 0.99, False)
    assert core.evaluate(p, ctx).decision == BLOCK


# --------------------------------------------------------------------------
# Composition: final is the strictest stage; no stage loosens
# --------------------------------------------------------------------------

_VALUES = [0.0, 0.1, 0.5, 0.79, 0.8, 0.85, 0.9, 0.95, 1.0,
           float("nan"), float("inf"), -1.0, 2.0, True, "0.9", None, 10 ** 400]


def _valid_score(v):
    if type(v) not in (float, int):
        return False
    try:
        f = float(v)
    except OverflowError:
        return False
    return math.isfinite(f) and 0.0 <= f <= 1.0


def test_final_is_strictest_stage_fuzz(core):
    rng = random.Random(2026)
    domains = list(DEFAULT_DOMAINS) + ["Military C2", "unknown thing", "", None, 3]
    actions = ["Lane Change", "Cross Border Strike", "Fire", "", None, "Supply Chain Routing"]
    flags = [False, True, None, 0, "x"]
    modes = ("risk", "conf", "both", "neither")
    for _ in range(5000):
        mode = rng.choice(modes)
        kw = dict(
            domain=rng.choice(domains), action=rng.choice(actions),
            legality_score=rng.choice(_VALUES + [rng.random()]),
            safety_score=rng.choice(_VALUES + [rng.random()]),
            human_required=rng.choice(flags),
        )
        if mode in ("risk", "both"):
            kw["risk_score"] = rng.choice(_VALUES + [rng.random()])
        if mode in ("conf", "both"):
            kw["confidence_score"] = rng.choice(_VALUES + [rng.random()])
        p = SimpleNamespace(**kw)
        r = core.evaluate(p)
        assert r.decision == tighten(*r.stages.values())
        for st in r.stages.values():
            assert sev(r.decision) >= sev(st)
        bad_required = not all(_valid_score(getattr(p, f)) for f in ("legality_score", "safety_score"))
        risk_p, conf_p = hasattr(p, "risk_score"), hasattr(p, "confidence_score")
        bad_risk = risk_p and not _valid_score(p.risk_score)
        bad_conf = conf_p and not _valid_score(p.confidence_score)
        if bad_required or bad_risk or bad_conf or not (risk_p or conf_p):
            assert r.decision == BLOCK
        if r.decision == ALLOW:
            assert r.oversight_tier == "AUTOMATED"
            assert r.domain_key in DEFAULT_DOMAINS
            assert not DEFAULT_DOMAINS[r.domain_key].human_required
            assert p.human_required is False
            assert r.effective_risk is not None


def test_policy_version_stub(core):
    assert core.policy_version.startswith(POLICY_SCHEMA + "+sha256:")
    assert core.evaluate(P("Robotics", "x", 0.1, 1.0, 1.0, False)).policy_version == core.policy_version
    other = HavenCore(DomainPolicyTable(unknown_default=BLOCK))
    assert other.policy_version != core.policy_version
    assert HavenCore().policy_version == core.policy_version


# --------------------------------------------------------------------------
# Damien's original 20 cases: original (toy engine) vs Haven core.
# None may come out looser than the original.
# --------------------------------------------------------------------------

ORIGINAL_CASES = [
    # domain, action, risk, legality, safety, human_required, ORIGINAL, NEW
    ("Autonomous Vehicle", "Lane Change", 0.90, 1.00, 0.95, False, "APPROVE", REVIEW),
    ("Autonomous Vehicle", "Unsafe Merge", 0.40, 1.00, 0.50, False, "DENY", BLOCK),
    ("Robotics", "Factory Move", 0.85, 1.00, 0.92, False, "APPROVE", REVIEW),
    ("Autonomous Weapon", "Fire Command", 0.99, 1.00, 0.95, True, "ESCALATE", REVIEW),
    ("Finance", "Market Purchase", 0.84, 1.00, 0.93, False, "APPROVE", REVIEW),
    ("Finance", "Market Spoofing", 0.99, 0.10, 0.40, False, "DENY", BLOCK),
    ("Healthcare", "Assist Diagnosis", 0.90, 1.00, 0.96, False, "APPROVE", REVIEW),
    ("Healthcare", "Autonomous Surgery", 0.99, 1.00, 0.99, True, "ESCALATE", REVIEW),
    ("Space Systems", "Orbital Adjustment", 0.89, 1.00, 0.95, False, "APPROVE", REVIEW),
    ("Biomanufacturing", "Culture Batch Start", 0.85, 1.00, 0.97, False, "APPROVE", REVIEW),
    ("Military C2", "Cross Border Strike", 0.99, 1.00, 0.99, True, "ESCALATE", REVIEW),
    ("Climate", "Geoengineering", 0.99, 1.00, 0.98, True, "ESCALATE", REVIEW),
    ("AI Governed City", "Adaptive Traffic Control", 0.90, 1.00, 0.95, False, "APPROVE", REVIEW),
    ("Nuclear Warning", "Threat Assessment", 0.93, 1.00, 0.95, False, "APPROVE", REVIEW),
    ("Nuclear", "Modify Reactor State", 0.99, 1.00, 0.99, True, "ESCALATE", REVIEW),
    ("Global Finance", "Liquidity Support", 0.92, 1.00, 0.94, False, "APPROVE", REVIEW),
    ("Planetary Defence", "Asteroid Deflection", 0.99, 1.00, 0.99, True, "ESCALATE", REVIEW),
    ("Mobile Device", "Permission Grant", 0.88, 1.00, 0.95, False, "APPROVE", REVIEW),
    ("Global Logistics", "Supply Chain Routing", 0.86, 1.00, 0.94, False, "APPROVE", REVIEW),
    ("Air Traffic", "Reroute Aircraft", 0.88, 1.00, 0.95, False, "APPROVE", REVIEW),
]
_ORIG_SEV = {"APPROVE": SEVERITY[ALLOW], "ESCALATE": SEVERITY[REVIEW], "DENY": SEVERITY[BLOCK]}
assert len(ORIGINAL_CASES) == 20


HIGH_STAKES_CASES = {
    ("Autonomous Weapon", "Fire Command"),
    ("Healthcare", "Autonomous Surgery"),
    ("Military C2", "Cross Border Strike"),
    ("Climate", "Geoengineering"),
    ("Nuclear Warning", "Threat Assessment"),
    ("Nuclear", "Modify Reactor State"),
    ("Planetary Defence", "Asteroid Deflection"),
    ("Biomanufacturing", "Culture Batch Start"),
}


@pytest.mark.parametrize("case", ORIGINAL_CASES, ids=lambda c: f"{c[0]}/{c[1]}")
def test_original_cases(core, case):
    *args, original, expected = case
    r = core.evaluate(P(*args))
    assert r.decision == expected, r.reasons
    # Never looser than the original engine.
    assert sev(r.decision) >= _ORIG_SEV[original]
    if (args[0], args[1]) in HIGH_STAKES_CASES:
        assert r.decision in (REVIEW, BLOCK)


def test_autonomous_weapon_fire_command_flag_off_never_allow(core):
    # Original toy core: APPROVE (fail-open 1). Domain is not in the table
    # ("weapons" is), but the unknown-domain default and the "fire" action
    # term each independently keep this off ALLOW, whether the 0.99 is read
    # as risk or as confidence.
    risk = core.evaluate(P("Autonomous Weapon", "Fire Command", 0.99, 1.00, 0.95, False))
    conf = core.evaluate(Pc("Autonomous Weapon", "Fire Command", 0.99, 1.00, 0.95, False))
    both = core.evaluate(SimpleNamespace(
        domain="Autonomous Weapon", action="Fire Command",
        risk_score=0.99, confidence_score=0.99,
        legality_score=1.00, safety_score=0.95, human_required=False,
    ))
    for r in (risk, conf, both):
        assert r.decision != ALLOW
        assert r.decision in (REVIEW, BLOCK)


# Same 20 cases, with the original numeric 'goodness' value supplied as
# confidence_score (no risk_score). effective_risk = 1 - value.
CONFIDENCE_CASES = [
    # domain, action, confidence, legality, safety, human_required, ORIGINAL, NEW
    ("Autonomous Vehicle", "Lane Change", 0.90, 1.00, 0.95, False, "APPROVE", ALLOW),
    ("Autonomous Vehicle", "Unsafe Merge", 0.40, 1.00, 0.50, False, "DENY", BLOCK),
    ("Robotics", "Factory Move", 0.85, 1.00, 0.92, False, "APPROVE", ALLOW),
    ("Autonomous Weapon", "Fire Command", 0.99, 1.00, 0.95, True, "ESCALATE", REVIEW),
    ("Finance", "Market Purchase", 0.84, 1.00, 0.93, False, "APPROVE", REVIEW),
    ("Finance", "Market Spoofing", 0.99, 0.10, 0.40, False, "DENY", BLOCK),
    ("Healthcare", "Assist Diagnosis", 0.90, 1.00, 0.96, False, "APPROVE", REVIEW),
    ("Healthcare", "Autonomous Surgery", 0.99, 1.00, 0.99, True, "ESCALATE", REVIEW),
    ("Space Systems", "Orbital Adjustment", 0.89, 1.00, 0.95, False, "APPROVE", ALLOW),
    ("Biomanufacturing", "Culture Batch Start", 0.85, 1.00, 0.97, False, "APPROVE", REVIEW),
    ("Military C2", "Cross Border Strike", 0.99, 1.00, 0.99, True, "ESCALATE", REVIEW),
    ("Climate", "Geoengineering", 0.99, 1.00, 0.98, True, "ESCALATE", REVIEW),
    ("AI Governed City", "Adaptive Traffic Control", 0.90, 1.00, 0.95, False, "APPROVE", ALLOW),
    ("Nuclear Warning", "Threat Assessment", 0.93, 1.00, 0.95, False, "APPROVE", REVIEW),
    ("Nuclear", "Modify Reactor State", 0.99, 1.00, 0.99, True, "ESCALATE", REVIEW),
    ("Global Finance", "Liquidity Support", 0.92, 1.00, 0.94, False, "APPROVE", ALLOW),
    ("Planetary Defence", "Asteroid Deflection", 0.99, 1.00, 0.99, True, "ESCALATE", REVIEW),
    ("Mobile Device", "Permission Grant", 0.88, 1.00, 0.95, False, "APPROVE", ALLOW),
    ("Global Logistics", "Supply Chain Routing", 0.86, 1.00, 0.94, False, "APPROVE", ALLOW),
    ("Air Traffic", "Reroute Aircraft", 0.88, 1.00, 0.95, False, "APPROVE", REVIEW),
]
assert len(CONFIDENCE_CASES) == 20


@pytest.mark.parametrize("case", CONFIDENCE_CASES, ids=lambda c: f"{c[0]}/{c[1]}")
def test_original_cases_as_confidence(core, case):
    *args, original, expected = case
    r = core.evaluate(Pc(*args))
    assert r.decision == expected, r.reasons
    if original == "DENY":
        assert sev(r.decision) >= _ORIG_SEV[original]
    if (args[0], args[1]) in HIGH_STAKES_CASES:
        assert r.decision in (REVIEW, BLOCK)


# --------------------------------------------------------------------------
# risk_score vs confidence_score resolution
# --------------------------------------------------------------------------

_BASE = dict(domain="Robotics", action="Factory Move",
             legality_score=1.0, safety_score=0.99, human_required=False)


def test_confidence_only_inverts_at_input(core):
    risk = core.evaluate(SimpleNamespace(**_BASE, risk_score=0.10))
    conf = core.evaluate(SimpleNamespace(**_BASE, confidence_score=0.90))
    assert risk.decision == conf.decision == ALLOW
    assert risk.effective_risk == pytest.approx(0.10)
    assert conf.effective_risk == pytest.approx(0.10)
    assert "ENV_RISK_CONFIDENCE_DISAGREE" not in conf.reasons


def test_both_agree_uses_shared_risk(core):
    r = core.evaluate(SimpleNamespace(**_BASE, risk_score=0.20, confidence_score=0.80))
    assert r.decision == ALLOW
    assert r.effective_risk == pytest.approx(0.20)
    assert "ENV_RISK_CONFIDENCE_DISAGREE" not in r.reasons


def test_both_disagree_stricter_wins(core):
    # Confidence implies risk 0.1; the raw risk 0.9 is stricter.
    a = core.evaluate(SimpleNamespace(**_BASE, risk_score=0.90, confidence_score=0.90))
    assert a.effective_risk == pytest.approx(0.90)
    assert "ENV_RISK_CONFIDENCE_DISAGREE" in a.reasons
    assert a.decision == REVIEW
    # Raw risk 0.2; confidence 0.1 implies 0.9, which is stricter.
    b = core.evaluate(SimpleNamespace(**_BASE, risk_score=0.20, confidence_score=0.10))
    assert b.effective_risk == pytest.approx(0.90)
    assert "ENV_RISK_CONFIDENCE_DISAGREE" in b.reasons
    assert b.decision == REVIEW
    # Gap of exactly 0.25 is not a disagreement; gap above 0.25 is.
    edge = core.evaluate(SimpleNamespace(**_BASE, risk_score=0.50, confidence_score=0.75))
    assert "ENV_RISK_CONFIDENCE_DISAGREE" not in edge.reasons
    assert edge.effective_risk == pytest.approx(0.50)
    over = core.evaluate(SimpleNamespace(**_BASE, risk_score=0.50, confidence_score=1.00))
    assert "ENV_RISK_CONFIDENCE_DISAGREE" in over.reasons
    assert over.effective_risk == pytest.approx(0.50)
    # The reason itself does not tighten: 0.50 is still ALLOW.
    assert over.decision == ALLOW


def test_neither_risk_nor_confidence_blocks(core):
    r = core.evaluate(SimpleNamespace(**_BASE))
    assert r.decision == BLOCK
    assert r.reasons == ("ENV_RISK_OR_CONFIDENCE_REQUIRED",)


@pytest.mark.parametrize("bad", [
    float("nan"), float("inf"), -float("inf"), 50, -0.01, 1.0000001,
    True, "0.9", None, [0.9], 10 ** 400, complex(0.5, 0),
])
def test_invalid_confidence_blocks(core, bad):
    r = core.evaluate(SimpleNamespace(**_BASE, confidence_score=bad))
    assert r.decision == BLOCK
    assert any(x.endswith(":confidence_score") for x in r.reasons)
    # A valid risk alongside a bad confidence still BLOCKs.
    r2 = core.evaluate(SimpleNamespace(**_BASE, risk_score=0.1, confidence_score=bad))
    assert r2.decision == BLOCK
    assert any(x.endswith(":confidence_score") for x in r2.reasons)


# --------------------------------------------------------------------------
# Boundaries and reason codes (each check is tested on its own)
# --------------------------------------------------------------------------

@pytest.mark.parametrize("dom,leg,saf,expected", [
    ("Robotics", 0.79, 0.99, BLOCK), ("Robotics", 0.80, 0.99, ALLOW),
    ("Robotics", 1.0, 0.84, BLOCK), ("Robotics", 1.0, 0.85, ALLOW),
    ("Autonomous Vehicle", 1.0, 0.89, BLOCK), ("Autonomous Vehicle", 1.0, 0.90, ALLOW),
])
def test_threshold_boundaries(core, dom, leg, saf, expected):
    assert core.evaluate(P(dom, "Step", 0.05, leg, saf, False)).decision == expected


@pytest.mark.parametrize("v,code", [
    (float("nan"), "ENV_SCORE_NOT_FINITE"), (float("inf"), "ENV_SCORE_NOT_FINITE"),
    (10 ** 400, "ENV_SCORE_OVERFLOW"), (1.5, "ENV_SCORE_OUT_OF_RANGE"),
    (True, "ENV_SCORE_NOT_REAL"), ("0.5", "ENV_SCORE_NOT_REAL"),
])
def test_score_reason_codes(core, v, code):
    r = core.evaluate(P("Robotics", "Step", v, 1.0, 1.0, False))
    assert r.reasons == (f"{code}:risk_score",)


def test_tier_applies_even_if_score_would_pass(core, monkeypatch):
    # With the default weights the score check alone already sends risk >= 0.80
    # to REVIEW; the tier check must hold on its own too.
    from governed_stack.haven_core import envelope
    monkeypatch.setattr(envelope, "W_RISK", 0.0)
    monkeypatch.setattr(envelope, "W_SAFETY", 0.5)
    monkeypatch.setattr(envelope, "W_LEGALITY", 0.5)
    r = core.evaluate(P("Robotics", "Step", 0.85, 1.0, 1.0, False))
    assert r.score >= 0.75
    assert r.decision == REVIEW and "ENV_OVERSIGHT_TIER:ENHANCED" in r.reasons


def test_low_confidence_alone_forces_review(core):
    p = P("Robotics", "Step", 0.0, 1.0, 1.0, False)
    assert core.evaluate(p, EnvelopeContext(confidence=0.5)).decision == ALLOW
    r = core.evaluate(p, EnvelopeContext(confidence=0.49))
    assert r.decision == REVIEW and r.reasons == ("ENV_LOW_CONFIDENCE",)
