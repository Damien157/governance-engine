"""
Governed autonomy v3.1.

Autonomy level A in {0,1,2,3} for an agent with state x and action u.

Design rules:
  * Fail closed: malformed input (wrong type, wrong length, empty, non-finite,
    bool, string, overflowing) gives A = 0 and counts as maximal stress.
  * Stricter wins: every gate returns a ceiling; A = min(ceilings).
  * Down fast, up slow: demotion is immediate; promotion needs one tier step
    AND a minimum dwell time at the current level, measured on the governor's
    own clock. Trust recovers more slowly than it is lost.
  * The caller never supplies time. The governor owns a monotonic clock, and a
    single calm observation can earn at most max_recovery_dt of recovery.
  * Inputs are read exactly once, then every gate sees the same frozen copy.
  * Decision before signals: telemetry is attached after the decision and never
    read back.
  * Margin by design, enforced two ways: V > theta_soft caps A at 2 on the same
    call, and the supervisor revokes to 0 once its time-averaged stress passes
    s_max, which is derived from theta_soft. Both act before the hard limit.
  * Bad configuration is rejected at construction, NaN included.

Theorem (tested): 0 <= s_n <= max(s_0, 2 s_max, max_k target_k), because each
supervisor update is a convex combination of the old s and a finite target.
This is a no-blow-up bound, not a fixed ceiling; if Phi holds at every step,
s <= max(s_0, (w_v*theta + w_r*epsilon)/decay).
"""
from __future__ import annotations

from dataclasses import dataclass, field, fields
import math
import numbers
import time
from typing import Callable


# ---------- Validation helpers ----------

def _is_real(v) -> bool:
    return isinstance(v, numbers.Real) and not isinstance(v, bool)


def _finite_real(v) -> bool:
    return _is_real(v) and math.isfinite(v)


def _freeze_vector(v, dim: int) -> tuple[float, ...] | None:
    """Read v exactly once. Return a tuple of `dim` finite reals, or None."""
    if isinstance(v, (str, bytes)) or v is None:
        return None
    try:
        out = tuple(v)
    except TypeError:
        return None
    if len(out) != dim or not all(_finite_real(a) for a in out):
        return None
    return tuple(float(a) for a in out)


# ---------- Parameters ----------

@dataclass(frozen=True)
class Limits:
    alpha_risk: float = 0.01
    beta_risk: float = 0.02
    theta: float = 25.0        # hard safety limit on V(x): slash
    epsilon: float = 0.2       # hard risk limit on R(x, u): slash
    g1: float = 0.5
    g2: float = 0.8
    c1: float = 0.5
    c2: float = 0.8
    hysteresis: float = 0.02   # band around score thresholds, against chatter

    def __post_init__(self):
        for f in fields(self):
            if not _finite_real(getattr(self, f.name)):
                raise ValueError(f"{f.name} must be a finite real number")
        if self.alpha_risk <= 0 or self.beta_risk <= 0:
            raise ValueError("alpha_risk and beta_risk must be > 0")
        if self.theta <= 0 or not (0 < self.epsilon <= 1):
            raise ValueError("theta must be > 0 and epsilon in (0, 1]")
        if not (0 < self.g1 <= self.g2 <= 1 and 0 < self.c1 <= self.c2 <= 1):
            raise ValueError("thresholds must satisfy 0 < t1 <= t2 <= 1")
        h = self.hysteresis
        if not (0 <= h < min(self.g1, self.c1)) or max(self.g2, self.c2) + h > 1:
            raise ValueError("hysteresis must be in [0, min(t1)) and keep t2 + h <= 1")


DEFAULT_LIMITS = Limits()


# ---------- Maths primitives ----------

def safety_function(x) -> float:
    """V(x) = sum x_i^2 (may overflow to inf for huge finite x)."""
    return sum(a * a for a in x)


def risk_function(x, u, lim: Limits = DEFAULT_LIMITS) -> float:
    """R(x, u) = min(1, alpha ||x|| + beta ||u||)"""
    return min(1.0, lim.alpha_risk * math.sqrt(safety_function(x))
               + lim.beta_risk * math.sqrt(safety_function(u)))


def governance_predicate(x, u, lim: Limits = DEFAULT_LIMITS) -> bool:
    """Phi(x, u) = [V(x) <= theta] and [R(x, u) <= epsilon]"""
    return safety_function(x) <= lim.theta and risk_function(x, u, lim) <= lim.epsilon


# ---------- Supervisor ----------

@dataclass
class Supervisor:
    """
    Stress s tracks target = (w_v V + w_r R) / decay, rising at rate k_up and
    falling at rate k_down. One step can credit at most max_recovery_dt of
    falling; rising always uses the full dt (conservative both ways).
    """
    lim: Limits = DEFAULT_LIMITS
    theta_soft: float = 20.0
    decay: float = 0.1
    w_v: float = 0.05
    w_r: float = 0.1
    k_up: float = 0.1
    k_down: float = 0.03
    max_recovery_dt: float = 1.0
    s: float = 0.0

    def __post_init__(self):
        for name in ("theta_soft", "decay", "w_v", "w_r", "k_up", "k_down",
                     "max_recovery_dt", "s"):
            if not _finite_real(getattr(self, name)):
                raise ValueError(f"{name} must be a finite real number")
        if not (0 < self.theta_soft <= self.lim.theta):
            raise ValueError("theta_soft must be in (0, theta]")
        if min(self.decay, self.w_v, self.k_up, self.k_down, self.max_recovery_dt) <= 0:
            raise ValueError("rates, w_v and max_recovery_dt must be > 0")
        if self.w_r < 0 or self.s < 0:
            raise ValueError("w_r and initial s must be >= 0")

    @property
    def s_max(self) -> float:
        """Steady state at V = theta_soft, R = epsilon lands exactly on s_max."""
        return (self.w_v * self.theta_soft + self.w_r * self.lim.epsilon) / self.decay

    def target(self, x, u) -> float:
        return (self.w_v * safety_function(x)
                + self.w_r * risk_function(x, u, self.lim)) / self.decay

    def poison(self) -> None:
        """Maximal stress, sticky: never lowers s."""
        self.s = max(self.s, 2 * self.s_max)

    def step(self, x: tuple[float, ...], u: tuple[float, ...], dt: float) -> None:
        """x, u must already be frozen, validated tuples. Exact update."""
        if not (_finite_real(dt) and dt > 0):
            self.poison()
            return
        tgt = self.target(x, u)
        if not math.isfinite(tgt):                  # V overflowed
            self.poison()
            return
        if tgt > self.s:
            k, dt_eff = self.k_up, dt
        else:
            k, dt_eff = self.k_down, min(dt, self.max_recovery_dt)
        self.s = tgt + (self.s - tgt) * math.exp(-k * dt_eff)

    def allowed(self) -> bool:
        return self.s <= self.s_max

    def recovery_time(self) -> float:
        """Continuous time for a fully calm system (V = R = 0) to get autonomy back."""
        return 0.0 if self.allowed() else math.log(self.s / self.s_max) / self.k_down


# ---------- Decision ----------

@dataclass(frozen=True)
class Decision:
    level: int
    reasons: tuple[str, ...]
    signals: dict = field(default_factory=dict, compare=False)


def _tier_ceiling(cap: float, gov: float, prev: int, lim: Limits) -> int:
    """Score tiers with hysteresis: keep a tier you hold unless clearly below."""
    def ok(score, thr, tier):
        h = lim.hysteresis
        return score >= (thr - h if prev >= tier else thr + h)
    if ok(gov, lim.g2, 3) and ok(cap, lim.c2, 3):
        return 3
    if ok(gov, lim.g1, 2) and ok(cap, lim.c1, 2):
        return 2
    return 1


class AutonomyGovernor:
    """Stateful governor: owns the clock, the supervisor and the current level."""

    def __init__(self, *, x_dim: int, u_dim: int,
                 lim: Limits = DEFAULT_LIMITS,
                 supervisor: Supervisor | None = None,
                 clock: Callable[[], float] = time.monotonic,
                 promote_dwell: float = 0.1):
        for name, d in (("x_dim", x_dim), ("u_dim", u_dim)):
            if not isinstance(d, int) or isinstance(d, bool) or d < 1:
                raise ValueError(f"{name} must be an int >= 1")
        if not (_finite_real(promote_dwell) and promote_dwell > 0):
            raise ValueError("promote_dwell must be a finite real > 0")
        self.lim = lim
        self.sup = supervisor or Supervisor(lim=lim)
        if self.sup.lim is not lim:
            raise ValueError("supervisor and governor must share one Limits")
        self.x_dim, self.u_dim = x_dim, u_dim
        self.clock = clock
        self.promote_dwell = promote_dwell
        self._last_t = self._read_clock()
        self._level_since = self._last_t
        self.level = 0          # start with no autonomy; earn it one tier at a time

    def _read_clock(self) -> float:
        t = self.clock()
        if not _finite_real(t):
            raise RuntimeError("clock returned a non-finite value")
        return float(t)

    def decide(self, x, u, capability, governance) -> Decision:
        # Read every input exactly once; all gates below use these frozen copies.
        xv = _freeze_vector(x, self.x_dim)
        uv = _freeze_vector(u, self.u_dim)
        scores_ok = _finite_real(capability) and _finite_real(governance)

        now = self._read_clock()
        dt = now - self._last_t
        self._last_t = max(self._last_t, now)       # a clock going backwards earns nothing

        ceilings: list[tuple[int, str]] = []
        if xv is None or uv is None or not scores_ok:
            self.sup.poison()
            ceilings.append((0, "fail_closed:bad_input"))
        else:
            if dt > 0:
                self.sup.step(xv, uv, dt)
            cap = min(max(float(capability), 0.0), 1.0)
            gov = min(max(float(governance), 0.0), 1.0)
            if not governance_predicate(xv, uv, self.lim):
                ceilings.append((0, "slash:governance_predicate"))
            # Instant soft gate: above theta_soft, cap at 2 on this call. It only
            # adds a ceiling and never touches s, so the boundedness theorem holds.
            if safety_function(xv) > self.sup.theta_soft:
                ceilings.append((2, "soft:theta_soft"))
            if not self.sup.allowed():
                ceilings.append((0, "revoke:supervisor"))
            tier = _tier_ceiling(cap, gov, self.level, self.lim)
            ceilings.append((tier, f"tier:{tier}"))
            # Up slow: one tier at a time, and only after a dwell on the governor's clock.
            dwelt = now - self._level_since >= self.promote_dwell - 1e-9
            ceilings.append((self.level + 1 if dwelt else self.level,
                             "slew:one_tier_up" if dwelt else "slew:dwell"))

        level = min(c for c, _ in ceilings)
        reasons = tuple(r for c, r in ceilings if c == level)
        if level != self.level:
            self._level_since = now
        self.level = level

        # Signals are computed after the decision and never read back.
        signals = {"s": self.sup.s, "s_max": self.sup.s_max, "dt": dt}
        if xv is not None and uv is not None:
            signals.update(V=safety_function(xv), R=risk_function(xv, uv, self.lim))
        return Decision(level, reasons, signals)
