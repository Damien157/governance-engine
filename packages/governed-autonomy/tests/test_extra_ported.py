"""Pinky's 10 attacks (autonomy-verify/test_extra.py) ported to v3.1.

dt is no longer a decide() argument, so time comes from a fake clock.
Each attack first climbs to tier 3, so a level-0 result means the gate
fired rather than "never promoted".
"""
import math
import pytest
from governed_autonomy import (
    AutonomyGovernor, Limits, Supervisor, governance_predicate,
)
try:
    from governed_autonomy import risk_function
except ImportError:
    risk_function = None

STEP = 0.1

class Clock:
    def __init__(self): self.n = 0
    def __call__(self): return self.n * STEP

def G(xd=2, ud=1, lim=None):
    c = Clock()
    kw = dict(x_dim=xd, u_dim=ud, clock=c)
    if lim is not None:
        kw["lim"] = lim
    g = AutonomyGovernor(**kw); g.fake = c
    return g

def call(g, x, u, cap=0.9, gv=0.9, ticks=1):
    g.fake.n += ticks
    return g.decide(x, u, cap, gv)

def tier3(g, x=None):
    x = x or [1.0] * g.x_dim
    for _ in range(4):
        call(g, x, [0.0])
    assert g.level == 3

def test_generator_x_must_not_bypass_hard_slash():
    g = G(); tier3(g)
    d = call(g, (a for a in [10.0, 0.0]), [0.0], 1.0, 1.0)
    assert d.level == 0 and "slash:governance_predicate" in d.reasons

def test_generator_u_must_not_bypass_risk_gate():
    assert governance_predicate([1.0, 1.0], [100.0]) is False
    g = G(); tier3(g)
    d = call(g, [1.0, 1.0], (a for a in [100.0]))
    assert d.level == 0 and "slash:governance_predicate" in d.reasons

def test_empty_vector_is_fail_closed():
    g = G(); tier3(g)
    ds = [call(g, [], [], 1.0, 1.0) for _ in range(3)]
    assert [d.level for d in ds] == [0, 0, 0]
    assert all("fail_closed:bad_input" in d.reasons for d in ds)

def test_caller_time_jump_must_not_flush_supervisor_stress():
    g = G()
    for _ in range(600):
        call(g, [3.4, 3.4], [0.0])
    predicted = g.sup.recovery_time()
    assert predicted > 1.0
    d = call(g, [0.0, 0.0], [0.0], ticks=10**7)      # 1e6 time units in one gap
    assert d.level == 0 and not g.sup.allowed()

def test_negative_risk_weights_must_not_make_predicate_hold():
    try:
        lim = Limits(alpha_risk=-1e9, beta_risk=-1e9)
    except ValueError:
        return
    assert not governance_predicate([4.0], [1e6], lim), risk_function([4.0], [1e6], lim)

def test_negative_hysteresis_must_be_rejected_or_not_promote_below_threshold():
    try:
        lim = Limits(hysteresis=-0.5)
    except ValueError:
        return
    g = G(1, 1, lim)
    assert all(call(g, [0.0], [0.0], 0.3, 0.3).level <= 1 for _ in range(5))

def test_non_finite_limits_must_be_rejected():
    for kw in (dict(theta=math.nan), dict(theta=math.inf), dict(hysteresis=math.nan),
               dict(hysteresis=-0.5), dict(alpha_risk=math.nan)):
        with pytest.raises(ValueError):
            Limits(**kw)
    with pytest.raises(ValueError):
        Supervisor(decay=math.nan)

def test_infinite_theta_must_not_allow_hard_slash_bypass():
    with pytest.raises(ValueError):
        Limits(theta=math.inf)

def test_bool_scores_are_not_treated_as_one():
    g = G(); tier3(g)
    ds = [call(g, [0.0, 0.0], [0.0], True, True) for _ in range(3)]
    assert [d.level for d in ds] == [0, 0, 0]
    assert all("fail_closed:bad_input" in d.reasons for d in ds)

def test_overflow_must_not_nan_supervisor_stress():
    g = G(1, 1)
    call(g, [1e200], [0.0], 1.0, 1.0)
    assert math.isfinite(g.sup.s)
    for _ in range(100):
        call(g, [0.0], [0.0], 1.0, 1.0, ticks=100)
    assert math.isfinite(g.sup.s)
