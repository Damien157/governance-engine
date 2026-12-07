import math
import random

import pytest

from governed_autonomy import (
    AutonomyGovernor, Limits, Supervisor, governance_predicate,
)

CALM, U = [1.0, 1.0], [0.0]
STEP = 0.1


class FakeClock:
    """Integer ticks so time differences are exact multiples of STEP."""
    def __init__(self):
        self.n = 0

    def __call__(self):
        return self.n * STEP

    def tick(self, k=1):
        self.n += k


def G(**kw):
    clock = kw.pop("clock", None) or FakeClock()
    gov = AutonomyGovernor(x_dim=2, u_dim=1, clock=clock, **kw)
    gov.fake = clock
    return gov


def call(gov, x=CALM, u=U, cap=0.9, g=0.9, ticks=1):
    gov.fake.tick(ticks)
    return gov.decide(x, u, cap, g)


def climb(gov, x=CALM, cap=0.9, g=0.9, steps=5):
    d = None
    for _ in range(steps):
        d = call(gov, x=x, cap=cap, g=g)
    return d


# ---------- Tiers, slew, hysteresis ----------

def test_all_tiers_reachable():
    for (cap, g), want in {(0.9, 0.9): 3, (0.6, 0.6): 2, (0.9, 0.3): 1, (0.3, 0.9): 1}.items():
        assert climb(G(), cap=cap, g=g).level == want


def test_promotion_is_one_tier_per_step():
    gov = G()
    assert [call(gov).level for _ in range(4)] == [1, 2, 3, 3]


def test_promotion_needs_elapsed_time_not_call_count():
    gov = G()
    call(gov)                                            # level 1 after one dwell
    burst = [call(gov, ticks=0).level for _ in range(50)]
    assert burst == [1] * 50 and gov.level == 1
    assert call(gov).level == 2


def test_demotion_is_immediate():
    gov = G()
    climb(gov)
    d = call(gov, x=[6.0, 0.0])                          # V = 36 > theta
    assert d.level == 0 and "slash:governance_predicate" in d.reasons


def test_hysteresis_prevents_chatter_at_threshold():
    gov = G()
    climb(gov)
    assert [call(gov, g=g).level for g in (0.79, 0.81, 0.79, 0.81)] == [3, 3, 3, 3]
    assert call(gov, g=0.77).level == 2


# ---------- Fail closed ----------

def gen(seq):
    return (a for a in seq)


@pytest.mark.parametrize("kwargs", [
    dict(x=[math.nan, 0.0]), dict(x=[math.inf, 0.0]), dict(x=None),
    dict(x=[]), dict(u=[]), dict(x=[1.0]), dict(x=[1.0, 1.0, 1.0]),
    dict(x="ab"), dict(x=["1.0", "1.0"]), dict(x=[True, False]),
    dict(cap=math.nan), dict(g="high"), dict(cap=True), dict(g=False),
])
def test_fail_closed_on_bad_input(kwargs):
    gov = G()
    climb(gov)
    d = call(gov, **kwargs)
    assert d.level == 0 and d.reasons == ("fail_closed:bad_input",)


def test_generator_is_read_once_and_gated_on_the_same_values():
    gov = G()
    levels = [call(gov, x=gen([10.0, 0.0]), u=gen([0.0])).level for _ in range(4)]
    assert levels == [0, 0, 0, 0]                        # V = 100: slashed every time


def test_generator_input_that_is_safe_still_works():
    gov = G()
    assert [call(gov, x=gen(CALM), u=gen(U)).level for _ in range(4)] == [1, 2, 3, 3]


def test_bad_input_poisons_supervisor_until_recovered():
    gov = G()
    climb(gov)
    call(gov, x=[math.nan, 0.0])
    assert call(gov).level == 0


def test_overflowing_state_locks_out_but_still_recovers():
    gov = G()
    climb(gov)
    d = call(gov, x=[1e200, 0.0])
    assert d.level == 0 and math.isfinite(gov.sup.s)
    t = gov.sup.recovery_time()
    assert math.isfinite(t)
    climb(gov, x=[0.0, 0.0], steps=int(t / STEP) + 5)
    assert gov.level == 3


# ---------- Time is the governor's, not the caller's ----------

def test_decide_does_not_accept_dt():
    with pytest.raises(TypeError):
        G().decide(CALM, U, 0.9, 0.9, dt=1e6)


def test_one_long_calm_gap_cannot_skip_recovery():
    gov = G()
    climb(gov, x=[3.4, 3.4], steps=600)
    assert gov.level == 0 and gov.sup.recovery_time() > 1.0
    d = call(gov, x=[0.0, 0.0], ticks=10**7)             # a million time units later
    assert d.level == 0 and "revoke:supervisor" in d.reasons


def test_clock_running_backwards_earns_nothing():
    gov = G()
    climb(gov, x=[3.4, 3.4], steps=600)
    s0 = gov.sup.s
    gov.fake.n -= 1000
    call(gov, x=[0.0, 0.0], ticks=0)
    assert gov.sup.s == s0 and gov.level == 0


def test_bad_clock_is_an_error_not_a_grant():
    gov = G()
    gov.clock = lambda: math.nan
    with pytest.raises(RuntimeError):
        gov.decide(CALM, U, 0.9, 0.9)


# ---------- Supervisor dynamics ----------

def test_soft_margin_revokes_while_predicate_holds():
    hot = [3.4, 3.4]                                     # V = 23.1 < theta = 25
    assert governance_predicate(hot, U)
    d = climb(G(), x=hot, steps=600)
    assert d.level == 0 and d.reasons == ("revoke:supervisor",)


def test_s_max_is_the_steady_state_at_the_soft_limit():
    sup, lim = Supervisor(), Limits()
    x = (math.sqrt(sup.theta_soft), 0.0)
    u = ((lim.epsilon - lim.alpha_risk * math.sqrt(sup.theta_soft)) / lim.beta_risk,)
    for _ in range(5000):
        sup.step(x, u, STEP)
    assert sup.s == pytest.approx(sup.s_max, abs=1e-9)


def test_recovery_is_slower_than_loss_and_matches_prediction():
    sup = Supervisor()
    hot = (3.4, 3.4)
    while sup.allowed():
        sup.step(hot, (0.0,), STEP)
    for _ in range(400):
        sup.step(hot, (0.0,), STEP)
    predicted, t_back = sup.recovery_time(), 0.0
    while not sup.allowed():
        sup.step((0.0, 0.0), (0.0,), STEP)
        t_back += STEP
    assert abs(t_back - predicted) <= STEP + 1e-9
    assert sup.k_down < sup.k_up


def test_supervisor_state_is_bounded_for_all_inputs():
    """0 <= s_n <= max(s_0, 2 s_max, max_k target_k)."""
    rng = random.Random(0)
    sup = Supervisor()
    bound = max(sup.s, 2 * sup.s_max)
    pool = [1e200, 0.0, 3.4, 4.99, 5.0, 7.0, -3.0]
    for _ in range(20000):
        x = tuple(rng.choice(pool) if rng.random() < 0.3 else rng.uniform(-6, 6) for _ in range(2))
        u = (rng.uniform(-10, 10),)
        dt = rng.choice([1e-3, 0.1, 1.0, 50.0, 0.0, -1.0, math.nan])
        t = sup.target(x, u)
        if math.isfinite(t):
            bound = max(bound, t)
        sup.step(x, u, dt)
        assert 0.0 <= sup.s <= bound + 1e-9


def test_supervisor_bound_under_admissible_inputs():
    sup, lim = Supervisor(), Limits()
    cap = (sup.w_v * lim.theta + sup.w_r * lim.epsilon) / sup.decay
    x, u = (5.0, 0.0), ((lim.epsilon - 0.05) / lim.beta_risk,)
    assert governance_predicate(x, u)
    for _ in range(100000):
        sup.step(x, u, STEP)
        assert sup.s <= cap + 1e-9
    assert sup.s == pytest.approx(cap, abs=1e-9)


def test_decision_ignores_signals():
    a, b = G(), G()
    da, _ = climb(a), climb(b)
    da.signals["s"] = 1e9
    assert call(a).level == call(b).level == 3


# ---------- Configuration ----------

@pytest.mark.parametrize("kw", [
    dict(g1=0.9, g2=0.5), dict(alpha_risk=-1.0), dict(beta_risk=-1.0),
    dict(alpha_risk=0.0), dict(theta=math.inf), dict(theta=math.nan),
    dict(epsilon=math.nan), dict(hysteresis=-0.1), dict(hysteresis=math.nan),
    dict(hysteresis=0.5), dict(g2=0.99, hysteresis=0.02), dict(g1=True),
])
def test_bad_limits_rejected(kw):
    with pytest.raises(ValueError):
        Limits(**kw)


@pytest.mark.parametrize("kw", [
    dict(theta_soft=30.0), dict(decay=math.nan), dict(decay=-0.1),
    dict(k_down=math.inf), dict(max_recovery_dt=0.0), dict(s=-1.0), dict(s=math.nan),
])
def test_bad_supervisor_rejected(kw):
    with pytest.raises(ValueError):
        Supervisor(**kw)


@pytest.mark.parametrize("kw", [
    dict(x_dim=0, u_dim=1), dict(x_dim=2, u_dim=True), dict(x_dim=2.0, u_dim=1),
])
def test_bad_governor_rejected(kw):
    with pytest.raises(ValueError):
        AutonomyGovernor(**kw)


def test_mismatched_limits_rejected():
    with pytest.raises(ValueError):
        AutonomyGovernor(x_dim=2, u_dim=1, lim=Limits(),
                         supervisor=Supervisor(lim=Limits(theta=30.0)))


def test_bad_dwell_rejected():
    with pytest.raises(ValueError):
        AutonomyGovernor(x_dim=2, u_dim=1, promote_dwell=math.nan)
