"""Regressions found by check_negative_controls.py.

Each test here exists because a single-property mutant of v3.2 passed the
rest of the suite. Remove one and the checker reports that mutant SURVIVED.
"""
import math

import pytest

from governed_autonomy import AutonomyGovernor, Supervisor, risk_function


class Clock:
    def __init__(self):
        self.t = 0.0

    def __call__(self):
        return self.t


def _gov():
    c = Clock()
    return AutonomyGovernor(x_dim=2, u_dim=1, clock=c), c


# --- risk is a norm, not a signed sum --------------------------------------

def test_risk_uses_the_norm_of_x_so_sign_does_not_matter():
    assert risk_function((-3.0, -4.0), (0.0,)) == pytest.approx(0.05)
    assert risk_function((-3.0, -4.0), (0.0,)) == risk_function((3.0, 4.0), (0.0,))


def test_negative_state_still_slashes_on_risk():
    # V = 25 = theta (allowed), so only R can slash: R = 0.01*5 + 0.02*7.6 = 0.202 > 0.2.
    g, c = _gov()
    c.t = 1.0
    d = g.decide((-3.0, -4.0), (-7.6,), 1.0, 1.0)
    assert d.level == 0
    assert "slash:governance_predicate" in d.reasons


# --- rates that would disable the supervisor are refused -------------------

@pytest.mark.parametrize("name", ["k_up", "k_down", "decay", "w_v", "max_recovery_dt"])
@pytest.mark.parametrize("value", [0.0, -0.1])
def test_zero_or_negative_rate_is_rejected(name, value):
    # k_up = 0 would freeze stress at its start value and silently disable revocation.
    with pytest.raises(ValueError):
        Supervisor(**{name: value})


# --- the supervisor sees the frozen inputs, not the caller's objects -------

def test_generator_inputs_build_the_same_stress_as_tuples():
    hot_x, hot_u = (4.0, 2.9), (5.0,)          # V = 24.41: below theta, above theta_soft
    ga, ca = _gov()
    gb, cb = _gov()
    for i in range(1, 30):
        ca.t = cb.t = i * 0.5
        ga.decide(hot_x, hot_u, 1.0, 1.0)
        gb.decide((v for v in hot_x), (v for v in hot_u), 1.0, 1.0)
    assert ga.sup.s > 0
    assert math.isclose(gb.sup.s, ga.sup.s, rel_tol=1e-12)
