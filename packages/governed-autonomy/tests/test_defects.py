"""Fail-closed regressions for D1–D4, fixed in v3.2.

v3.1 fails these; v3.2 must pass them. They are also run by hand against
negative_controls/governed_autonomy_alt.py (see README).
"""
import itertools
from fractions import Fraction

import pytest

from governed_autonomy import AutonomyGovernor, Limits


class Clk:
    t = 0.0
    def __call__(self): return self.t


def gov(**kw):
    c = Clk()
    return c, AutonomyGovernor(x_dim=1, u_dim=1, clock=c, **kw)


def _last_time(g):
    """Last accepted clock reading: `_last_t` (v3.x) or `_last_time` (negative-control module)."""
    return g._last_t if hasattr(g, "_last_t") else g._last_time


def climbed(**kw):
    c, g = gov(**kw)
    for _ in range(10):
        c.t += 0.1
        g.decide([0.0], [0.0], 0.9, 0.9)
    assert g.level == 3
    c.t += 0.1
    return c, g


@pytest.mark.parametrize("which", ["x", "u", "capability", "governance"])
def test_D1_huge_int_must_fail_closed_not_raise(which):
    c, g = climbed()
    args = dict(x=[0.0], u=[0.0], capability=0.9, governance=0.9)
    args[which] = [10**400] if which in ("x", "u") else 10**400
    # Positional, so the same call works on both implementations.
    d = g.decide(args["x"], args["u"], args["capability"], args["governance"])
    assert d.level == 0
    assert d.reasons == ("fail_closed:bad_input",)


def test_D1_huge_fraction_must_fail_closed_not_raise():
    c, g = climbed()
    d = g.decide([Fraction(10**400)], [0.0], 0.9, 0.9)
    assert d.level == 0 and d.reasons == ("fail_closed:bad_input",)


def test_D1_huge_int_clock_raises_runtime_error():
    c, g = climbed()
    s0, lv, last = g.sup.s, g.level, _last_time(g)
    c.t = 10**400
    with pytest.raises(RuntimeError, match="clock returned a non-finite value"):
        g.decide([0.0], [0.0], 0.9, 0.9)
    assert (g.sup.s, g.level, _last_time(g)) == (s0, lv, last)
    c.t = last + 0.1
    assert g.decide([0.0], [0.0], 0.9, 0.9).level == 3


class Liar(float):
    """finite as a float, but float(self) returns something else."""
    def __new__(cls, v, ret):
        o = super().__new__(cls, v); o.ret = ret; return o
    def __float__(self): return self.ret


def test_D2_float_subclass_nan_reaches_the_gates_and_fails_open_with_epsilon_1():
    lim = Limits(epsilon=1.0)            # legal config
    c, g = climbed(lim=lim)
    d = g.decide([0.0], [Liar(0.0, float("nan"))], 0.9, 0.9)
    assert d.level == 0
    assert d.reasons == ("fail_closed:bad_input",)


def test_D2b_frozen_value_equals_validated_value():
    """Gates see float(a), not the unconverted stored value."""
    c, g = climbed()
    d = g.decide([Liar(0.0, -5.0)], [0.0], 0.9, 0.9)
    assert d.signals["V"] == 25.0
    assert d.level == 2
    assert d.reasons == ("soft:theta_soft",)


def test_D3_unbounded_or_raising_iterable_fails_closed():
    class Bad:
        def __iter__(self): raise ValueError("boom")
    c, g = climbed()
    d = g.decide(Bad(), [0.0], 0.9, 0.9)
    assert d.level == 0 and d.reasons == ("fail_closed:bad_input",)


def test_D3_mid_iteration_exception_fails_closed():
    def gen():
        yield 1.0
        raise RuntimeError("mid")
    c, g = climbed()
    d = g.decide(gen(), [0.0], 0.9, 0.9)
    assert d.level == 0 and d.reasons == ("fail_closed:bad_input",)


def test_D3_unbounded_iterator_fails_closed_without_exhausting_memory():
    _, g = climbed()
    d = g.decide(itertools.repeat(0.0), [0.0], 0.9, 0.9)
    assert d.level == 0 and d.reasons == ("fail_closed:bad_input",)
    d = g.decide(itertools.repeat(0.0, times=10**9), [0.0], 0.9, 0.9)
    assert d.level == 0 and d.reasons == ("fail_closed:bad_input",)


def test_D3_exact_length_generator_is_still_accepted_once():
    _, g = climbed()
    d = g.decide((a for a in [0.0]), [0.0], 0.9, 0.9)
    assert d.level == 3


def test_D4_clock_rollback_must_not_grant_dwell_credit():
    c, g = climbed()                 # level 3, last decide at t=1.0
    c.t = -1000.0                    # clock steps back
    assert g.decide([100.0], [0.0], 0.9, 0.9).level == 0     # demotion is immediate
    c.t = 1.0                        # back to the last pre-rollback reading: dt = 0
    d = g.decide([0.0], [0.0], 0.9, 0.9)
    assert d.signals["dt"] < 1e-9
    assert d.level == 0


def test_D4_genuine_monotone_dwell_after_rollback_still_promotes():
    c, g = climbed()
    c.t = -1000.0
    assert g.decide([100.0], [0.0], 0.9, 0.9).level == 0
    c.t = 1.1                        # 0.1 past last max-seen time
    d = g.decide([0.0], [0.0], 0.9, 0.9)
    assert d.level == 1
    assert "slew:one_tier_up" in d.reasons
