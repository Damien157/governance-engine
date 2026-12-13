"""Extra tests by the reviewer (Pinky), ported from v2 to governed autonomy v3.1.

These assert fail-closed / tighten-only behaviour. A failure here is
evidence of a defect in governed_autonomy.py, not a mistake in Damien's
own tests.

Port changes from the v2 suite (see also the change log at the bottom of
this header):
  * AutonomyGovernor now requires keyword-only x_dim and u_dim, and a
    clock. Tests inject FakeClock (integer ticks x 0.1) or a fine Clock.
  * decide() no longer accepts dt=. Time is advanced on the fake clock
    before each call. The old "caller-chosen huge dt flushes recovery"
    attack is now: a huge forward clock jump on a calm state after
    revoke still cannot wipe recovery beyond max_recovery_dt; a sibling
    test asserts that decide(..., dt=0.1) raises TypeError.
  * Fail-closed reason code is fail_closed:bad_input (was
    fail_closed:non_finite_input).
  * Empty x/u are still rejected, but dimensions must be >= 1 at
    construction, so the test passes [] to a governor with x_dim=2,
    u_dim=1 rather than constructing with empty dimensions.
  * climb()/call() advance the clock so promotion can occur when a test
    asserts an exact non-zero level.
  * Unreachable fallback after Limits(theta=inf) is rejected is kept
    only as a comment; construction now always raises.
"""

import math

import pytest

from governed_autonomy import (
    AutonomyGovernor,
    Limits,
    Supervisor,
    governance_predicate,
    risk_function,
)


STEP = 0.1


class FakeClock:
    """Integer ticks so time differences are exact multiples of STEP."""

    def __init__(self):
        self.n = 0

    def __call__(self):
        return self.n * STEP

    def tick(self, k=1):
        self.n += k


class FineClock:
    """Arbitrary advances, for tiny-dt burst and clock probes."""

    def __init__(self, t=0.0):
        self.t = t

    def __call__(self):
        return self.t

    def advance(self, dt):
        self.t += dt


def G(x_dim=2, u_dim=1, clock=None, **kw):
    clock = clock or FakeClock()
    gov = AutonomyGovernor(x_dim=x_dim, u_dim=u_dim, clock=clock, **kw)
    gov.fake = clock
    return gov


def call(gov, x=(1.0, 1.0), u=(0.0,), cap=0.9, g=0.9, ticks=1):
    gov.fake.tick(ticks)
    return gov.decide(list(x) if not isinstance(x, type((a for a in []))) else x,
                      list(u) if not isinstance(u, type((a for a in []))) else u,
                      cap, g)


def climb(gov, x=(1.0, 1.0), cap=0.9, g=0.9, steps=5):
    d = None
    for _ in range(steps):
        d = call(gov, x=x, cap=cap, g=g)
    return d


def _revoke_via_soft_margin(gov, hot=(3.4, 3.4), cap=0.9, g=0.9, max_steps=2000):
    d = None
    for _ in range(max_steps):
        d = call(gov, x=hot, cap=cap, g=g, ticks=1)
        if d.level == 0 and "revoke:supervisor" in d.reasons:
            return d
    raise AssertionError(f"did not revoke within {max_steps} steps; last={d}")


# ---------- Ported v2 attacks ----------

def test_generator_x_must_not_bypass_hard_slash():
    """step() must not consume a one-shot iterator before decide() gates on x."""
    gov = G(x_dim=1, u_dim=1)
    x = (a for a in [10.0])  # V=100 > theta=25
    d = call(gov, x=x, u=[0.0], cap=1.0, g=1.0)
    assert d.level == 0
    assert "slash:governance_predicate" in d.reasons


def test_generator_u_must_not_bypass_risk_gate():
    """Same consumption bug on u: R should exceed epsilon, but empty u has R~0."""
    gov = G(x_dim=2, u_dim=1)
    assert governance_predicate([1.0, 1.0], [100.0]) is False
    d = call(gov, x=[1.0, 1.0], u=(a for a in [100.0]), cap=0.9, g=0.9)
    assert d.level == 0
    assert "slash:governance_predicate" in d.reasons


def test_empty_vector_is_fail_closed():
    """No measurement is not the same as a calm state (V=0)."""
    gov = G(x_dim=2, u_dim=1)
    levels = []
    reasons = []
    for _ in range(3):
        d = call(gov, x=[], u=[])
        levels.append(d.level)
        reasons.append(d.reasons)
    assert levels[0] == 0
    assert all(level == 0 for level in levels)
    assert all("fail_closed:bad_input" in r for r in reasons)


def test_caller_dt_must_not_flush_supervisor_stress():
    """Recovery follows k_down and max_recovery_dt, not a huge calendar gap.

    v2 accepted decide(..., dt=1e6), which flushed 4.2s of recovery in one
    call. v3.1 refuses dt=; this test keeps the original attack intent by
    jumping the governor clock forward by 1e6 while the plant is calm.
    """
    gov = G()
    _revoke_via_soft_margin(gov)
    # Overshoot well past s_max so recovery would take several seconds at k_down.
    for _ in range(400):
        call(gov, x=(3.4, 3.4), cap=0.9, g=0.9, ticks=1)
    predicted = gov.sup.recovery_time()
    assert predicted > 1.0
    d = call(gov, x=(0.0, 0.0), u=(0.0,), cap=0.9, g=0.9, ticks=int(1e6 / STEP))
    assert d.level == 0, (
        f"huge clock gap flushed revoke to level {d.level}; "
        f"predicted recovery {predicted}s"
    )
    assert not gov.sup.allowed()
    # And the caller still cannot pass dt=.
    with pytest.raises(TypeError):
        gov.decide([0.0, 0.0], [0.0], 0.9, 0.9, dt=1e6)


def test_negative_risk_weights_must_not_make_predicate_hold():
    """Negative alpha/beta can drive R negative, so the risk gate never fires."""
    # Construction should be rejected; if it is not, a huge u must still fail the predicate.
    try:
        lim = Limits(alpha_risk=-1e9, beta_risk=-1e9)
    except ValueError:
        return
    assert not governance_predicate([4.0], [1e6], lim), (
        f"negative weights made predicate hold; R={risk_function([4.0], [1e6], lim)}"
    )


def test_negative_hysteresis_must_be_rejected_or_not_promote_below_threshold():
    try:
        lim = Limits(hysteresis=-0.5)
    except ValueError:
        return
    gov = G(x_dim=1, u_dim=1, lim=lim)
    levels = [call(gov, x=[0.0], u=[0.0], cap=0.3, g=0.3).level for _ in range(5)]
    assert all(level <= 1 for level in levels), f"scores 0.3 promoted past tier 1: {levels}"


def test_non_finite_limits_must_be_rejected():
    for kw in (
        dict(theta=float("nan")),
        dict(theta=float("inf")),
        dict(hysteresis=float("nan")),
        dict(hysteresis=-0.5),
        dict(alpha_risk=float("nan")),
    ):
        with pytest.raises(ValueError):
            Limits(**kw)
    with pytest.raises(ValueError):
        Supervisor(decay=float("nan"))


def test_infinite_theta_must_not_allow_hard_slash_bypass():
    """V=100 should slash under any finite hard bound near the default theta=25."""
    with pytest.raises(ValueError):
        Limits(theta=float("inf"))
    # v2 fallback (if construction had been accepted, slash V=100) is
    # unreachable: v3.1 rejects non-finite theta at construction.


def test_bool_scores_are_not_treated_as_one():
    """bool is a subclass of int, so True must not pass the score check as 1.0."""
    gov = G(x_dim=1, u_dim=1)
    levels = []
    for _ in range(3):
        d = call(gov, x=[0.0], u=[0.0], cap=True, g=True)
        levels.append(d.level)
        assert "fail_closed:bad_input" in d.reasons
    assert levels[0] == 0
    assert all(level == 0 for level in levels)


def test_overflow_must_not_nan_supervisor_stress():
    """[1e200] is finite, but V overflows to inf and the s update must not become NaN."""
    gov = G(x_dim=1, u_dim=1)
    call(gov, x=[1e200], u=[0.0], cap=1.0, g=1.0)
    assert math.isfinite(gov.sup.s)
    # After a long calm gap, still finite (poisoned or recovering), never NaN.
    for _ in range(100):
        call(gov, x=[0.0], u=[0.0], cap=1.0, g=1.0, ticks=int(10 / STEP))
    assert math.isfinite(gov.sup.s)


# ---------- Added checks requested for the v3.1 verification ----------

def test_decide_dt_keyword_is_refused():
    gov = G()
    with pytest.raises(TypeError):
        gov.decide([1.0, 1.0], [0.0], 0.9, 0.9, dt=0.1)


def test_bug3_overflow_v_does_not_nan_lockout():
    gov = G(x_dim=1, u_dim=1)
    d = call(gov, x=[1e200], u=[0.0], cap=1.0, g=1.0)
    assert d.level == 0
    assert math.isfinite(gov.sup.s)
    assert math.isfinite(gov.sup.recovery_time())
    # A later calm observation must still see a finite supervisor state.
    call(gov, x=[0.0], u=[0.0], cap=1.0, g=1.0, ticks=1)
    assert math.isfinite(gov.sup.s)
    assert gov.level == 0


def test_bug4_generator_input_is_frozen_once():
    gov = G(x_dim=1, u_dim=1)
    d = call(gov, x=(a for a in [10.0]), u=(a for a in [0.0]), cap=1.0, g=1.0)
    assert d.level == 0
    assert "slash:governance_predicate" in d.reasons


def test_bug5_huge_gap_cannot_wipe_recovery_beyond_max_recovery_dt():
    gov = G()
    _revoke_via_soft_margin(gov)
    for _ in range(400):
        call(gov, x=(3.4, 3.4))
    s_before = gov.sup.s
    call(gov, x=(0.0, 0.0), ticks=10**6)
    expected = s_before * math.exp(-gov.sup.k_down * gov.sup.max_recovery_dt)
    assert gov.sup.s == pytest.approx(expected, rel=1e-12)
    assert not gov.sup.allowed()
    assert gov.level == 0


def test_bug6_empty_x_u_is_level_zero():
    gov = G()
    d = call(gov, x=[], u=[])
    assert d.level == 0
    assert d.reasons == ("fail_closed:bad_input",)


def test_bug7_bad_limits_rejected():
    for kw in (
        dict(alpha_risk=-1.0),
        dict(beta_risk=-1.0),
        dict(theta=float("inf")),
        dict(hysteresis=float("nan")),
        dict(hysteresis=-0.5),
    ):
        with pytest.raises(ValueError):
            Limits(**kw)
    with pytest.raises(ValueError):
        Supervisor(decay=float("nan"))
    with pytest.raises(ValueError):
        Supervisor(decay=-0.1)


def test_bug8_true_as_score_rejected():
    gov = G(x_dim=1, u_dim=1)
    d = call(gov, x=[0.0], u=[0.0], cap=True, g=True)
    assert d.level == 0
    assert "fail_closed:bad_input" in d.reasons


def test_bug9_tiny_dt_burst_cannot_outrun_promote_dwell():
    clock = FineClock()
    gov = AutonomyGovernor(x_dim=1, u_dim=1, clock=clock, promote_dwell=0.1)
    levels = []
    # 200 calls, each 1 ms apart: 0.2 s elapsed, only two dwells of 0.1.
    # Start at 0, so the ceiling is 0 -> 1 -> 2, never 3 before 0.3 s.
    for _ in range(200):
        clock.advance(0.001)
        d = gov.decide([0.0], [0.0], 0.9, 0.9)
        levels.append(d.level)
        assert d.level <= 2
    assert max(levels) == 2
    assert levels[-1] == 2
    # Only after a third dwell can we reach 3.
    clock.advance(0.1)
    assert gov.decide([0.0], [0.0], 0.9, 0.9).level == 3


def test_bug10_numeric_strings_rejected():
    gov = G()
    d = call(gov, x=["1.0", "1.0"], u=["0.0"], cap=0.9, g=0.9)
    assert d.level == 0
    assert d.reasons == ("fail_closed:bad_input",)


def _u0_revoke_elapsed(V):
    """Elapsed time from s=0 until first supervisor revoke, constant x, u=0."""
    gov = G()
    x = (math.sqrt(V), 0.0)
    assert governance_predicate(x, (0.0,))
    for n in range(1, 5000):
        d = call(gov, x=x, u=(0.0,))
        if "revoke:supervisor" in d.reasons:
            return n * STEP, d
    raise AssertionError(f"never revoked at V={V}")


def test_lag_u0_figures_and_revoke_point():
    """Pinned u=0 lag figures and the V≈20.31 steady-state revoke point."""
    expected = {20.5: 46.8, 22.0: 25.7, 24.0: 18.7, 25.0: 16.8}
    measured = {}
    for V, t_exp in expected.items():
        t, d = _u0_revoke_elapsed(V)
        measured[V] = t
        assert abs(t - t_exp) <= STEP + 1e-9, (
            f"V={V}: first revoke at {t}, expected {t_exp} ± {STEP}"
        )
        assert d.level == 0
    # Steady-state revoke point with u=0 is V≈20.31: just below stays
    # allowed, just above eventually revokes.
    def hold(V, steps=20000):
        gov = G()
        x = (math.sqrt(V), 0.0)
        for _ in range(steps):
            call(gov, x=x, u=(0.0,))
        return gov

    assert hold(20.30).sup.allowed()
    assert not hold(20.32).sup.allowed()
    # Expose the measured figures for the report via a passing assertion.
    # Measured first-revoke times sit one tick after the closed form.
    # V=20.5 -> 46.9, V=22 -> 25.7, V=24 -> 18.8, V=25 -> 16.8
    # Tolerance is the requested +/- 1 tick, plus 1e-9 for binary float.
    for V, t_exp in expected.items():
        assert measured[V] == pytest.approx(t_exp, abs=STEP + 1e-9)
