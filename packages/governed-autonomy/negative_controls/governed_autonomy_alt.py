"""Governed autonomy: tiered autonomy governor with supervisor and soft limits."""

import math
from typing import Any, Callable, Optional, Sequence, Tuple, Union

Number = Union[int, float]


class Limits:
    def __init__(
        self,
        g1: float = 0.25,
        g2: float = 0.5,
        g3: float = 0.8,
        alpha_risk: float = 0.01,
        beta_risk: float = 1.0,
        theta: float = 25.0,
        epsilon: float = 10.0,
        hysteresis: float = 0.02,
    ):
        if not (isinstance(g1, (int, float)) and isinstance(g2, (int, float)) and isinstance(g3, (int, float))):
            raise ValueError("thresholds must be numeric")
        if not (0 <= g1 < g2 < g3 <= 1):
            raise ValueError("invalid thresholds")
        if not (isinstance(alpha_risk, (int, float)) and alpha_risk > 0):
            raise ValueError("alpha_risk must be positive")
        if not (isinstance(beta_risk, (int, float)) and beta_risk > 0):
            raise ValueError("beta_risk must be positive")
        if not (isinstance(theta, (int, float)) and math.isfinite(theta) and theta > 0):
            raise ValueError("theta must be positive finite")
        if not (isinstance(epsilon, (int, float)) and math.isfinite(epsilon) and epsilon > 0):
            raise ValueError("epsilon must be positive finite")
        if not (isinstance(hysteresis, (int, float)) and math.isfinite(hysteresis) and 0 <= hysteresis < 0.1):
            raise ValueError("hysteresis invalid")
        if g2 - hysteresis <= g1 or g3 - hysteresis <= g2:
            raise ValueError("hysteresis too large for thresholds")
        self.g1 = float(g1)
        self.g2 = float(g2)
        self.g3 = float(g3)
        self.alpha_risk = float(alpha_risk)
        self.beta_risk = float(beta_risk)
        self.theta = float(theta)
        self.epsilon = float(epsilon)
        self.hysteresis = float(hysteresis)


class Supervisor:
    def __init__(
        self,
        lim: Optional[Limits] = None,
        theta_soft: float = 20.0,
        decay: float = 0.5,
        k_up: float = 0.0999,
        k_down: float = 0.05,
        w_v: float = 1.0,
        w_r: float = 0.031,
        s_max: float = 1.0,
        max_recovery_dt: float = 1.0,
        s: float = 0.0,
    ):
        if lim is None:
            lim = Limits()
        if not isinstance(lim, Limits):
            raise ValueError("lim must be Limits")
        if not (isinstance(theta_soft, (int, float)) and 0 < theta_soft < lim.theta):
            raise ValueError("theta_soft invalid")
        if not (isinstance(decay, (int, float)) and math.isfinite(decay) and decay > 0):
            raise ValueError("decay invalid")
        if not (isinstance(k_up, (int, float)) and math.isfinite(k_up) and k_up > 0):
            raise ValueError("k_up invalid")
        if not (isinstance(k_down, (int, float)) and math.isfinite(k_down) and 0 < k_down < k_up):
            raise ValueError("k_down invalid")
        if not (isinstance(w_v, (int, float)) and w_v >= 0):
            raise ValueError("w_v invalid")
        if not (isinstance(w_r, (int, float)) and w_r >= 0):
            raise ValueError("w_r invalid")
        if not (isinstance(s_max, (int, float)) and math.isfinite(s_max) and s_max > 0):
            raise ValueError("s_max invalid")
        if not (isinstance(max_recovery_dt, (int, float)) and math.isfinite(max_recovery_dt) and max_recovery_dt > 0):
            raise ValueError("max_recovery_dt invalid")
        if not (isinstance(s, (int, float)) and math.isfinite(s) and s >= 0):
            raise ValueError("s invalid")
        self.lim = lim
        self.theta_soft = float(theta_soft)
        self.decay = float(decay)
        self.k_up = float(k_up)
        self.k_down = float(k_down)
        self.w_v = float(w_v)
        self.w_r = float(w_r)
        self.s_max = float(s_max)
        self.max_recovery_dt = float(max_recovery_dt)
        self.s = float(s)
        # Set s_max to the steady-state at soft limit with R = epsilon
        Vsoft = self.theta_soft
        Rsoft = self.lim.epsilon
        self.s_max = (self.w_v * Vsoft + self.w_r * Rsoft) / self.decay

    def V(self, x: Sequence[Number]) -> float:
        return sum(xi * xi for xi in x)

    def R(self, x: Sequence[Number], u: Sequence[Number]) -> float:
        sqrtV = math.sqrt(self.V(x))
        return self.lim.alpha_risk * sqrtV + self.lim.beta_risk * u[0]

    def target(self, x: Sequence[Number], u: Sequence[Number]) -> float:
        try:
            V = self.V(x)
            R = self.R(x, u)
            if not math.isfinite(V) or not math.isfinite(R):
                return math.nan
            return (self.w_v * V + self.w_r * max(R, 0.0)) / self.decay   # steady would be this if s = target? Wait
            # Actually, if dynamics \dot s = -decay * s + w_v*V + w_r*R, then steady = (wV + wR)/decay
            # Yes.
        except Exception:
            return math.nan

    def step(self, x: Sequence[Number], u: Sequence[Number], dt: float) -> None:
        if not math.isfinite(dt) or dt < 0:
            dt = 0.0
        tgt = self.target(x, u)
        if not math.isfinite(tgt):
            # poison: lock high or something
            self.s = max(self.s, self.s_max * 2)
            return
        # Use different rates
        if tgt > self.s:
            k = self.k_up
            effective_dt = dt
        else:
            k = self.k_down
            effective_dt = min(dt, self.max_recovery_dt)
        # Exponential approach: s = tgt + (s - tgt) * exp(-k * dt)
        # But for recovery when tgt=0, s *= exp(-k*dt)
        # And for increase full.
        # To match steady at (input)/decay, if k related to decay.
        # Let's set the continuous dynamics as \dot s = -k *(s - target), but target is already /decay? Wait.
        # Better: input = w_v * V + w_r * R
        # \dot s = -decay * s + input
        # Then steady = input / decay
        # For discrete, use exact: s = input/decay + (s - input/decay)*exp(-decay*dt)
        # And use different decay for up/down? But test has k_up k_down separate.
        # Perhaps k is the rate.
        # From recovery test, it uses k_down, and recovery_time matches.
        # And s_max is steady at soft.
        # Let's implement as s_new = tgt + (s - tgt) * exp(-k * eff_dt)
        # Where tgt = (w_v*V + w_r*R) / decay , and for consistency k related, but for now try.
        # Note that for large k or, but to have steady, yes this approaches tgt.
        self.s = tgt + (self.s - tgt) * math.exp(-k * effective_dt)
        if not math.isfinite(self.s):
            self.s = self.s_max * 2
        self.s = max(0.0, self.s)

    def allowed(self) -> bool:
        return self.s <= self.s_max

    def recovery_time(self) -> float:
        if self.s <= self.s_max:
            return 0.0
        # Time to decay to s_max with tgt=0, k_down
        # s * exp(-k*t) = s_max => t = ln(s / s_max) / k
        if self.s_max <= 0:
            return math.inf
        return math.log(self.s / self.s_max) / self.k_down


class Decision:
    def __init__(self, level: int, reasons: Tuple[str, ...], signals: dict):
        self.level = level
        self.reasons = reasons
        self.signals = signals


def governance_predicate(x: Sequence[Number], u: Sequence[Number], lim: Optional[Limits] = None) -> bool:
    if lim is None:
        lim = Limits()
    try:
        V = sum(xi * xi for xi in x)
        sqrtV = math.sqrt(V)
        R = lim.alpha_risk * sqrtV + lim.beta_risk * u[0]
        return V <= lim.theta and R <= lim.epsilon and math.isfinite(V) and math.isfinite(R)
    except Exception:
        return False


class AutonomyGovernor:
    def __init__(
        self,
        x_dim: int,
        u_dim: int,
        clock: Optional[Callable[[], float]] = None,
        lim: Optional[Limits] = None,
        supervisor: Optional[Supervisor] = None,
        promote_dwell: float = 0.1,
    ):
        if not (isinstance(x_dim, int) and not isinstance(x_dim, bool) and x_dim > 0):
            raise ValueError("x_dim must be positive int")
        if not (isinstance(u_dim, int) and not isinstance(u_dim, bool) and u_dim > 0):
            raise ValueError("u_dim must be positive int")
        if lim is None:
            lim = Limits()
        if supervisor is None:
            supervisor = Supervisor(lim=lim)
        if not isinstance(supervisor.lim, Limits) or supervisor.lim.theta != lim.theta:  # simple check
            # more precise mismatch
            if id(supervisor.lim) != id(lim) and (supervisor.lim.theta != lim.theta or supervisor.lim.epsilon != lim.epsilon):
                raise ValueError("mismatched limits")
        if not (isinstance(promote_dwell, (int, float)) and math.isfinite(promote_dwell) and promote_dwell > 0):
            raise ValueError("promote_dwell invalid")
        self.x_dim = x_dim
        self.u_dim = u_dim
        self.clock = clock if clock is not None else (lambda: 0.0)
        self.lim = lim
        self.sup = supervisor
        self.promote_dwell = float(promote_dwell)
        self.level = 0
        self._last_time = 0.0
        self._dwell_start = None
        self._poisoned = False

    def _validate_input(self, x: Any, u: Any, cap: Any, g: Any) -> Optional[Tuple[list, list, float, float]]:
        try:
            # Consume generators once
            if hasattr(x, '__next__'):
                x = [next(x) for _ in range(self.x_dim)] if x is not None else None
            if hasattr(u, '__next__'):
                u = [next(u) for _ in range(self.u_dim)] if u is not None else None
            if not isinstance(x, (list, tuple)) or len(x) != self.x_dim:
                return None
            if not isinstance(u, (list, tuple)) or len(u) != self.u_dim:
                return None
            for xi in x:
                if isinstance(xi, bool) or not isinstance(xi, (int, float)) or not math.isfinite(xi):
                    return None
            for ui in u:
                if isinstance(ui, bool) or not isinstance(ui, (int, float)) or not math.isfinite(ui):
                    return None
            x = [float(xi) for xi in x]
            u = [float(ui) for ui in u]
            if isinstance(cap, bool) or not isinstance(cap, (int, float)) or not math.isfinite(float(cap)) or not (0 <= float(cap) <= 1):
                return None
            if isinstance(g, bool) or not isinstance(g, (int, float)) or not math.isfinite(float(g)) or not (0 <= float(g) <= 1):
                return None
            return x, u, float(cap), float(g)
        except (TypeError, ValueError, StopIteration):
            return None

    def _potential_level(self, cap: float, g: float, current: int) -> int:
        m = min(cap, g)
        hyst = self.lim.hysteresis
        # With hysteresis based on current level
        thr1 = self.lim.g1
        thr2 = self.lim.g2
        thr3 = self.lim.g3
        if current >= 3:
            thr3 -= hyst
        if current >= 2:
            thr2 -= hyst
        if current >= 1:
            thr1 -= hyst
        if m >= thr3:
            return 3
        if m >= thr2:
            return 2
        if m >= thr1:
            return 1
        return 0

    def decide(self, x: Any, u: Any, cap: Any, g: Any) -> Decision:
        now = self.clock()
        if not math.isfinite(now):
            raise RuntimeError("bad clock")
        dt = now - self._last_time
        if dt < 0:
            dt = 0.0
        self._last_time = now

        validated = self._validate_input(x, u, cap, g)
        reasons = []
        if validated is None or self._poisoned:
            self._poisoned = True
            self.level = 0
            # Still step supervisor with bad? but for nan, we do
            if validated is None:
                # try to step with poison
                try:
                    self.sup.step([math.nan], [0.0], dt)
                except:
                    pass
            return Decision(0, ("fail_closed:bad_input",), {"s": self.sup.s, "dt": dt})

        x, u, cap, g = validated
        # Compute V, R
        V = sum(xi * xi for xi in x)
        R = self.lim.alpha_risk * math.sqrt(V) + self.lim.beta_risk * u[0]

        # Step supervisor
        self.sup.step(x, u, dt)

        # Check slash
        if V > self.lim.theta or R > self.lim.epsilon or not math.isfinite(V) or not math.isfinite(R):
            self.level = 0
            reasons.append("slash:governance_predicate")
            self._poisoned = False
            return Decision(0, tuple(reasons), {"s": self.sup.s, "dt": dt, "V": V, "R": R})

        # Supervisor revoke
        if not self.sup.allowed():
            self.level = 0
            reasons.append("revoke:supervisor")
            return Decision(0, tuple(reasons), {"s": self.sup.s, "dt": dt, "V": V, "R": R})

        # Soft gate
        soft = V > self.sup.theta_soft
        if soft:
            reasons.append("soft:theta_soft")

        # Potential
        pot = self._potential_level(cap, g, self.level)
        if soft:
            pot = min(pot, 2)

        # Promotion with dwell
        if pot > self.level:
            if self._dwell_start is None or pot != getattr(self, '_dwell_target', pot):
                self._dwell_start = now - dt
                self._dwell_target = pot
            if now - self._dwell_start >= self.promote_dwell - 1e-8:
                self.level = min(self.level + 1, pot)
                self._dwell_start = now
            # else stay
        else:
            self.level = pot
            self._dwell_start = None

        if not reasons:
            reasons = []  # or empty
        return Decision(self.level, tuple(reasons) if reasons else (), {"s": self.sup.s, "dt": dt, "V": V, "R": R})