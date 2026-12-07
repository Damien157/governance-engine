"""Soft-limit gate and revocation lag.

The lag figures are pinned: changing k_up, the weights or theta_soft should
fail a test here, on purpose.
"""
import math

import pytest

from governed_autonomy import AutonomyGovernor, Limits, Supervisor, governance_predicate

STEP = 0.1
LIM = Limits()
SUP = Supervisor()


class FakeClock:
    def __init__(self):
        self.n = 0

    def __call__(self):
        return self.n * STEP


def G():
    clock = FakeClock()
    gov = AutonomyGovernor(x_dim=2, u_dim=1, clock=clock)
    gov.fake = clock
    return gov


def call(gov, x, u=(0.0,), cap=0.9, g=0.9, ticks=1):
    gov.fake.n += ticks
    return gov.decide(list(x), list(u), cap, g)


def x_for(V):
    return (math.sqrt(V), 0.0)


def u_for_eps(V):
    """u that puts R just under epsilon at this V (just under, so Phi holds)."""
    return ((LIM.epsilon - LIM.alpha_risk * math.sqrt(V)) / LIM.beta_risk - 1e-9,)


def at_tier3(gov):
    for _ in range(3):
        call(gov, (1.0, 1.0))
    assert gov.level == 3


def revoke_time(V, risk_at_eps):
    gov = G()
    x = x_for(V)
    u = u_for_eps(V) if risk_at_eps else (0.0,)
    assert governance_predicate(x, u)
    for n in range(1, 5000):
        d = call(gov, x, u)
        assert d.level <= 2                       # soft gate holds during the lag
        if "revoke:supervisor" in d.reasons:
            return n * STEP
    raise AssertionError("never revoked")


# ---------- The instant gate ----------

def test_just_above_theta_soft_caps_at_2():
    gov = G()
    at_tier3(gov)
    d = call(gov, (4.0, 2.0001))                  # V just above 20
    assert d.level == 2 and d.reasons == ("soft:theta_soft",)


def test_exactly_theta_soft_is_not_capped():
    gov = G()
    at_tier3(gov)
    assert call(gov, (4.0, 2.0)).level == 3       # V == 20.0 exactly


def test_soft_gate_demotes_on_the_same_call():
    gov = G()
    at_tier3(gov)
    assert call(gov, (5.0, 0.0)).level == 2       # V = 25, one call


def test_soft_gate_blocks_promotion_to_3_but_allows_2():
    gov = G()
    levels = [call(gov, (4.5, 0.0)).level for _ in range(5)]   # V = 20.25
    assert levels == [1, 2, 2, 2, 2]


def test_back_below_theta_soft_promotes_again():
    gov = G()
    at_tier3(gov)
    call(gov, (4.5, 0.0))
    assert gov.level == 2
    assert call(gov, (1.0, 1.0)).level == 3


def test_soft_gate_never_touches_supervisor_state():
    gov, ref = G(), Supervisor()
    for V in (1.0, 20.5, 24.0, 19.0, 25.0, 3.0):
        d = call(gov, x_for(V))
        ref.step(x_for(V), (0.0,), d.signals["dt"])   # same dt the governor used
        assert gov.sup.s == ref.s


def test_above_theta_is_slash_not_soft():
    gov = G()
    at_tier3(gov)
    d = call(gov, (5.0, 0.1))                     # V = 25.01 > theta
    assert d.level == 0 and "slash:governance_predicate" in d.reasons


# ---------- Revocation lag (pinned) ----------

@pytest.mark.parametrize(("V", "risk_at_eps", "expected"), [
    (20.5, False, 46.83), (22.0, False, 25.68), (24.0, False, 18.74), (25.0, False, 16.75),
    (20.5, True, 37.33), (22.0, True, 24.16), (24.0, True, 18.08), (25.0, True, 16.25),
])
def test_revocation_lag(V, risk_at_eps, expected):
    t = revoke_time(V, risk_at_eps)
    assert expected - 1e-6 <= t <= expected + STEP + 1e-6


def test_lag_shrinks_as_V_rises():
    times = [revoke_time(V, False) for V in (20.5, 22.0, 24.0, 25.0)]
    assert times == sorted(times, reverse=True)


# ---------- Steady-state revoke point ----------

def hold(V, u, steps=20000):
    gov = G()
    for _ in range(steps):
        call(gov, x_for(V), u)
    return gov


def test_steady_state_u0_below_revoke_point_never_revokes():
    assert hold(20.30, (0.0,)).sup.allowed()


def test_steady_state_u0_above_revoke_point_revokes():
    assert not hold(20.32, (0.0,)).sup.allowed()


def test_steady_state_risk_at_eps_revoke_point_is_20():
    assert hold(19.99, u_for_eps(19.99)).sup.allowed()
    assert not hold(20.01, u_for_eps(20.01)).sup.allowed()


# ---------- Time, not observation count ----------

def test_one_long_hot_gap_counts_in_full():
    gov = G()
    call(gov, x_for(24.0))
    d = call(gov, x_for(24.0), ticks=1000)        # 100 time units in one step
    assert d.level == 0 and "revoke:supervisor" in d.reasons


def test_one_long_calm_gap_credits_at_most_max_recovery_dt():
    gov = G()
    for _ in range(600):
        call(gov, x_for(24.0))
    s_before = gov.sup.s
    call(gov, (0.0, 0.0), ticks=10**6)
    expected = s_before * math.exp(-SUP.k_down * SUP.max_recovery_dt)
    assert gov.sup.s == pytest.approx(expected, rel=1e-12)


def test_lag_is_the_same_for_fine_and_coarse_sampling():
    def t_revoke(ticks):
        gov, t = G(), 0
        while gov.sup.allowed():
            call(gov, x_for(24.0), ticks=ticks)
            t += ticks
        return t * STEP
    fine, coarse = t_revoke(1), t_revoke(10)
    assert abs(fine - coarse) <= 10 * STEP + 1e-9
