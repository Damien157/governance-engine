# governed-autonomy (v3.2)

A fail-closed governor that turns an agent's state `x`, action `u`, capability
score and governance score into an autonomy level `A` in {0, 1, 2, 3}. It has
no runtime dependencies (standard library only) and is independent of
`governed_stack`. It is not on the live `GovernedStack` decision path.

This package supersedes v3.1. The repo-root `governed_autonomy/` copy of v3.1 has
been removed (D1, D2, D3 and D4 all fail on it); this package is the only one.

## Behaviour

- **Fail closed.** Malformed input (wrong type or length, empty, non-finite,
  bool, string, overflowing) gives `A = 0` and counts as maximal stress.
- **Min of ceilings.** Every gate returns a ceiling; `A` is the minimum.
- **Soft gate.** `V > theta_soft` (default 20) caps `A` at 2 on the same call
  (`soft:theta_soft`). Exactly `V = 20` may still be tier 3.
- **Supervisor revoke.** A time-averaged stress supervisor later revokes to 0
  once stress passes `s_max`, which is derived from `theta_soft`.
- **Governor-owned clock.** The caller does not supply `dt`. Rising steps use
  the full elapsed time; `max_recovery_dt` (default 1.0) caps falling steps
  only.
- **Read once.** `x` and `u` are read exactly once; every gate sees the same
  frozen values.

## What v3.2 fixes (v3.1 defects D1 to D4)

| ID | v3.1 defect | v3.2 fix |
|---|---|---|
| D1 | A huge int (e.g. `10**400`) raised `OverflowError` instead of failing closed. | `_freeze_real` converts first, then validates; any conversion error is fail-closed. A huge-int clock reading raises `RuntimeError` and leaves state unchanged. |
| D2 | An overridden `__float__` meant the gates used a different value from the one validated; with `epsilon = 1.0` this failed open. | The value the gates see is the converted float that was validated. |
| D3 | `tuple(v)` caught only `TypeError`; other errors and unbounded iterators escaped. | Iteration uses `islice` capped at `dim + 1`; any exception is fail-closed. |
| D4 | A clock rollback granted dwell credit. | Dwell and `_level_since` use the monotone max-seen time. |

Gate behaviour, reason strings, pinned lag figures and the supervisor bound are
otherwise unchanged from v3.1. `src/governed_autonomy.py` is the reviewed v3.2
module, byte for byte (sha256
`b2c22cb9995a76922ce2712e24fda459a3204b2c9053e50ce6ed1cb23308272d`).

## Tests

```
cd packages/governed-autonomy
pip install -e ".[dev]"
pytest
```

127 tests, all against `governed_autonomy`:

| File | Tests | Notes |
|---|---|---|
| `test_governed_autonomy.py` | 57 | v3.1 test suite |
| `test_soft_limit.py` | 22 | soft gate, pinned revocation lag, revoke points |
| `test_extra_ported.py` | 10 | fail-closed attacks ported to the fake clock |
| `test_defects.py` | 14 | regressions for D1 to D4; v3.1 fails them, v3.2 passes |
| `test_extra_v2_port.py` | 11 | the reviewer's v2 attacks that `test_extra_ported.py` does not have, moved here from the repo-root `governed_autonomy/tests/test_extra.py`; its other 9 tests had the same names and the same or weaker assertions as ones in `test_extra_ported.py` and were dropped (the `fail_closed:bad_input` reason check from two of them was merged into `test_extra_ported.py`) |
| `test_regressions.py` | 13 | holes found by `check_negative_controls.py` (see below) |

These tests are not collected by `scripts/run_all_works_tests.py`; they run in
their own CI job (`governed-autonomy` in `.github/workflows/ci.yml`, Python
3.12 and 3.13): pytest, then `check_negative_controls.py`.

## Negative control

`negative_controls/governed_autonomy_alt.py` is a look-alike implementation
that is **not** part of this package (not installable, not imported by any
test). It is kept unmodified (sha256
`8981e985045e5f533a4d9416fc6781f257cb6e34135edf5e4038f2ff35b8f71b`) only to
show that the test suite can tell a weaker implementation from the reference.
It is unsafe and must not be used. It is not Damien's work.

Run by hand as the module under test (copy it to a scratch directory as
`governed_autonomy.py`, with `tests/` beside it) it failed 11 of the 103 tests that existed before `test_extra_v2_port.py` and `test_regressions.py`:

- D1: `test_D1_huge_int_must_fail_closed_not_raise` for `x`, `u`, `capability`
  and `governance` (raises `OverflowError`), and
  `test_D1_huge_int_clock_raises_runtime_error` (`OverflowError`, not
  `RuntimeError`).
- D2: `test_D2_float_subclass_nan_reaches_the_gates...` (reaches level 0, but via
  `slash:governance_predicate` rather than as bad input).
- D3: `test_D3_mid_iteration_exception_fails_closed` and
  `test_D3_unbounded_iterator_fails_closed_without_exhausting_memory` (it reads
  only `x_dim` items, so an over-length or unbounded iterator is accepted).
- D4: `test_D4_clock_rollback_must_not_grant_dwell_credit` (dwell credit is
  granted), and `test_D4_genuine_monotone_dwell_after_rollback_still_promotes`
  (it does promote, but never emits the `slew:one_tier_up` reason, so that
  failure is a reason-string difference, not a D4 defect).
- `test_soft_limit.py::test_revocation_lag[20.5-False-46.83]` (revokes at 46.80).

### Enforced in CI

`check_negative_controls.py` runs the whole suite against the reference module,
which must pass, and then against:

- every file in `negative_controls/`: the look-alike above, and
  `governed_autonomy_v3_1.py`, the v3.1 module from the repo-root copy
  (sha256 `7a9f4cf9…`), kept so the D1 to D4 tests stay proven;
- 16 single-property mutants of `src/governed_autonomy.py`: risk as a signed
  sum, soft gate off, no poisoning, bad input not fail-closed, recovery cap
  off, rising stress capped, no dwell, no revoke, predicate ignored, tier 3
  unreachable, `k_up = 0` accepted, supervisor re-reading raw input, and D1,
  D2, D3 and D4 each put back.

Each must make at least one test fail. A mutant whose anchor text is missing or
appears twice, or that does not compile, is an error, not a catch. If anything
survives, the step exits 1 and names it.

Its first run found three survivors (signed-sum risk, `k_up = 0` accepted,
supervisor re-reading raw input). `tests/test_regressions.py` now catches all
three: 18 of 18. When a new defect is found, add a test that fails on it, add a
mutant or control that reproduces it, and check that the script catches it.
Mutant anchors are exact text, so a change to an anchored line must update the
mutant in the same commit.

## Known gaps

- **Placeholder rates.** `k_up`, `k_down`, the weights and the limits are
  placeholders, not tuned against a real agent.
- **Spoofed inputs belong at the boundary.** The governor validates what it is
  given; it cannot know whether the values are true.
- **Poisoning DoS.** Bad input poisons the supervisor; lockout lasts about
  `ln 2 / k_down` (about 23 time units), at least 24 calm calls at the default
  `max_recovery_dt = 1`.
- **Soft-limit lag.** The supervisor revokes slowly. With `u = 0` an agent held
  just above `theta_soft` keeps tier 2 for about 46.8, 25.7, 18.7 and 16.8 time
  units at `V` = 20.5, 22, 24 and 25 (37.3, 24.2, 18.1 and 16.3 when `R` is at
  `epsilon`). Steady-state revoke points are `V > 20.31` at `u = 0` and
  `V > 20.0` at `R = epsilon`. Pinned by tests.
- **Proof status.** The boundedness argument is on paper plus property tests;
  it is not machine-checked.
- **Possible 2/3 switching near `V = 20`**, at most once per dwell. A small
  band on the gate would fix it if it matters in practice.
- **Not machine-linted.** The module and tests are vendored as reviewed and are
  not checked by ruff or mypy (ruff reports I001/E702 on them).

## Credit

- The v3.1 module and its 79 tests (57 + 22) came from another AI assistant
  that Damien used and are Damien's design and tests.
- The 10 ported fail-closed attacks were written by Pinky and ported to v3.1's
  fake clock in #67/#68 (tests/test_extra_ported.py).
- The defect findings D1 to D4, the v3.2 fixes and `test_defects.py` are
  Pinky's.
