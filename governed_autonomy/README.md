# Governed autonomy

A small, standard-library Python governor that sets an agent's autonomy
level `A` in `{0, 1, 2, 3}` from its state `x`, its action `u`, a capability
score, and a governance-confidence score. It is a side package in this
repository; it does not take part in the mail, calendar, or social gates.

The module is pure Python and has no third-party dependencies.

## Usage

```python
from governed_autonomy import AutonomyGovernor

gov = AutonomyGovernor(x_dim=2, u_dim=1)  # clock defaults to time.monotonic
d = gov.decide(x=[1.0, 1.0], u=[0.0], capability=0.9, governance=0.9)
d.level      # 0..3
d.reasons    # which gates set the level, e.g. ("revoke:supervisor",)
d.signals    # telemetry: V, R, s, s_max, dt  (never read back)
```

The caller never passes time. Tests inject a fake clock.

From the repository root:

```bash
python -m pytest -q governed_autonomy/tests
```

## The model

| Symbol | Definition |
| --- | --- |
| Safety | `V(x) = Σ xᵢ²` |
| Risk | `R(x, u) = min(1, α‖x‖ + β‖u‖)` |
| Hard predicate | `Φ = [V ≤ θ] ∧ [R ≤ ε]` |
| Supervisor target | `T = (w_v·V + w_r·R) / decay` |
| Supervisor update | `s′ = T + (s − T)·e^(−k·dt_eff)`, with `k = k_up` if `T > s`, else `k_down` |
| Soft limit | `s_max = (w_v·θ_soft + w_r·ε) / decay` |

Defaults: `α = 0.01`, `β = 0.02`, `θ = 25`, `ε = 0.2`, `θ_soft = 20`,
`decay = 0.1`, `w_v = 0.05`, `w_r = 0.1`, `k_up = 0.1`, `k_down = 0.03`,
`max_recovery_dt = 1.0`, tier thresholds `0.5 / 0.8`, hysteresis `0.02`,
`promote_dwell = 0.1`.

`max_recovery_dt` caps falling supervisor steps only. A rising step always
uses the full elapsed `dt`, so a long gap while the state is hot counts in
full towards revocation.

## Gates (the lowest ceiling wins)

| Gate | Ceiling | Reason |
| --- | --- | --- |
| Malformed input | 0 | `fail_closed:bad_input` |
| `Φ` fails | 0 | `slash:governance_predicate` |
| `V > θ_soft` | 2 | `soft:theta_soft` |
| `s > s_max` | 0 | `revoke:supervisor` |
| Score tier | 1, 2 or 3 | `tier:n` |
| Slew | current + 1, or current if dwell not met | `slew:one_tier_up` / `slew:dwell` |

The soft gate fires on the same call when `V > θ_soft = 20`. Exactly
`V = 20` is still allowed tier 3. The gate only adds a ceiling; it does not
touch the supervisor state. The supervisor can still revoke to 0 later.

## Design rules

- **Fail closed.** Wrong type, wrong length, empty, NaN/∞, bool, numeric
  strings, or an overflowing `V` give `A = 0` and count as maximum stress.
- **Read once.** Each input is frozen into a tuple before any gate runs, so a
  generator cannot show the gates different values.
- **Stricter wins.** Each gate sets a ceiling; no gate can raise what another
  lowered.
- **Down fast, up slow.** Demotion is immediate. Promotion is one tier at a
  time and needs `promote_dwell` on the governor's clock. Trust falls at
  `k_up = 0.1` and recovers at `k_down = 0.03`.
- **The governor owns time.** It uses its own monotonic clock. One calm
  observation can credit at most `max_recovery_dt` of recovery, and a clock
  running backwards earns nothing.
- **Decision before signals.** Telemetry is attached after the decision and
  never read back.
- **Margin by design.** Two mechanisms act before the hard limit `θ = 25`:
  `V > θ_soft` caps the level at 2 immediately, and the supervisor revokes
  to 0 once its time-averaged stress passes `s_max`, which is derived from
  `θ_soft`. The supervisor is a lagging guard: a jump straight to a high but
  still admissible `V` is caught instantly by `Φ` or the soft gate, but
  `revoke:supervisor` itself takes time to accumulate.
- **Reject bad configuration at startup**, NaN and ∞ included.

## Boundedness theorem

**Claim.** For any sequence of inputs,
`0 ≤ sₙ ≤ max(s₀, 2·s_max, max_k T_k)`, where the max runs over the finite
targets seen so far.

This is a no-blow-up bound, not a fixed ceiling. Each supervisor update is a
convex combination of the old `s` and a finite target, or one of two special
steps:

- **Normal update.** With `q = e^(−k·dt_eff)` and `dt_eff > 0`, we have
  `0 < q < 1`, and `s′ = (1 − q)·T + q·s`. That is a weighted average, so
  `s′` lies between `s` and `T`. This holds for either rate `k` and any
  positive `dt`.
- **Poison.** `s′ = max(s, 2·s_max)`.
- **Skip** (`dt = 0` or non-positive). `s′ = s`.

`T ≥ 0` because `V`, `R` and the weights are non-negative, and `s₀ ≥ 0` is
enforced. Induction over the steps gives the claim.

**Corollary.** If `Φ` holds at every step,
`T ≤ (w_v·θ + w_r·ε)/decay = 12.7`, so `s` stays at or below
`max(s₀, 12.7)` for as long as the agent runs, and converges to `T` when
the input is held constant.

The 20,000- and 100,000-step property tests in
`tests/test_governed_autonomy.py` check the implementation against this
model. The proof itself is not machine-checked.

## Verified

These figures are from a run of this tree against the v3.1 module
(SHA-256 `7a9f4cf9…facdf7f13`), not from a claim in the original notes:

- **99 passed, 0 failed, 0 skipped**, twice: 57 tests in
  `tests/test_governed_autonomy.py` plus 22 in `tests/test_soft_limit.py`
  (the official 79) and 20 in the ported `tests/test_extra.py`.
- **Revocation lag**, from `s = 0` at constant `x` with `u = 0`, first
  `revoke:supervisor` (tick = 0.1). Measured vs closed form
  `t = −ln(1 − s_max/T)/k_up`:

  | `V` | Closed form | Measured |
  | --- | --- | --- |
  | 20.5 | 46.83 | 46.9 |
  | 22.0 | 25.68 | 25.7 |
  | 24.0 | 18.74 | 18.8 |
  | 25.0 | 16.75 | 16.8 |

  Each measurement is the first tick on or after the closed form (within
  one 0.1 tick). The official lag tests pin the more precise targets
  46.83 / 25.68 / 18.74 / 16.75 and also the `R ≈ ε` figures.
- **Steady-state revoke point** with `u = 0` is `V* ≈ 20.31`
  (`20.309867…`). Holding `V = 20.30` stays allowed; `V = 20.32` revokes.

## Known gaps

- **Rates are placeholders.** `k_up`, `k_down`, `max_recovery_dt`,
  `promote_dwell` and the weights have not been calibrated against real
  agent behaviour.
- **Spoofed inputs.** Whoever controls `x`, `u` or the scores controls the
  decision. Input integrity belongs at the boundary, not inside this
  module.
- **Denial of service by poisoning.** One bad input costs about
  `ln 2 / k_down ≈ 23` time units of lockout, and with
  `max_recovery_dt = 1.0` that is also at least 23 separate calm
  observations, not just 23 time units on the clock. That raises the cost
  of an attack, but someone who can send bad input repeatedly can keep
  autonomy at 0.
- **Hovering around `V = 20`.** A state near `θ_soft` can move between
  levels 2 and 3, at most once per dwell. A band on the soft gate would
  tighten that, but would need a real agent to tune against.
- **A bad clock.** `decide()` raises `RuntimeError` if the clock returns
  NaN or ∞, and it propagates whatever exception the clock raises. In both
  cases the governor does not grant a new level; callers must treat an
  exception as level 0. A clock running backwards earns no recovery
  (`signals["dt"]` may be negative; supervisor state is unchanged).
- **The tests check the code against its own model**, not that the model
  predicts a real agent.
- **Not machine-checked.** The boundedness argument is a proof sketch plus
  property tests.

## Credits

The module and its 79 official tests came from another AI tool Damien
used. The adversarial suite in `tests/test_extra.py` was written by Pinky
(one of Damien's assistants) against an earlier version, and was ported
to v3.1 by Chief of Staff.
