# governed-autonomy

Standalone autonomy-level governor. It is not on the live `GovernedStack`
decision path and has no runtime dependency on the rest of this repository.

It maps agent state `x` and action `u` to an autonomy level in `{0, 1, 2, 3}`.

This package contains two implementations. The same three test files run
against both. `haven-safety-filter` is not in this repository; the layout
follows `haven2/` (own `pyproject.toml`, `src/`, `tests/`) under a new
`packages/` tree so the package stays off the main runner.

## Implementations

| Module | Role | sha256 |
|---|---|---|
| `governed_autonomy` | Canonical v3.1 | `811feff20de6e7ab348ed4c10a7f840c8942407a20caf0399b7db60324ba049d` |
| `governed_autonomy_alt` | Second implementation, unmodified | `8981e985045e5f533a4d9416fc6781f257cb6e34135edf5e4038f2ff35b8f71b` |

The v3.1 hash does not start with `7a9f4cf9`. A copy of the same module
elsewhere on the verification box hashes to
`7a9f4cf9792487933d4440a21516e6a792869a2b6367b197504ede5facdf7f13`; the
only difference is that this tree's file has no trailing newline. The
package uses the v3.1 file as supplied.

## Behaviour (canonical v3.1)

- **Fail closed.** Malformed input (wrong type or length, empty, non-finite,
  bool, string, overflowing) yields level 0 and counts as maximal stress.
- **Min of ceilings.** Every gate returns a ceiling; the decision is the
  minimum of those ceilings.
- **Soft gate.** When the safety function `V` exceeds `theta_soft` (default
  20), the level is capped at 2 on the same call (`soft:theta_soft`). Exactly
  `V = 20` may still be tier 3. The gate does not touch supervisor state.
- **Supervisor revoke.** A time-averaged stress supervisor later revokes to 0
  once stress passes `s_max`, which is derived from `theta_soft`.
- **Governor-owned clock.** The caller does not supply `dt`. Rising steps use
  the full elapsed time. `max_recovery_dt` (default 1.0) caps falling
  (recovery) steps only, so a long calm gap earns at most that much recovery,
  and a long gap while the state is hot counts in full toward revocation.

## Test status

The suite is 79 of the package's own tests plus 10 reviewer attacks ported
to the fake clock (including a `u`-generator carrying a risky action).

- **v3.1 (`governed_autonomy`):** 89 passed.
- **alt (`governed_autonomy_alt`):** 88 passed, 1 xfailed (strict).
  - Its own 79 tests: 78 passed, 1 xfailed.
  - The 10 ported attacks all passed; none are xfailed.
  - Known deviation: `test_revocation_lag[20.5-False-46.83]` revokes at
    46.80 (step 468), one 0.1-step earlier than the pinned lag 46.83.
    Marked `pytest.mark.xfail(strict=True)` for the alt module only, so a
    later fix or a new failure is visible.
  - alt does not export `risk_function`. The import in
    `test_extra_ported.py` is optional; `risk_function` is used only as an
    assertion message and the assertion itself is unchanged.

## Dependencies and how to run

No runtime dependencies beyond the Python standard library. Tests need
`pytest`.

From the repository root (a `conftest.py` puts `src/` on `sys.path` and
parametrizes every test over both modules):

```bash
python -m pytest -q packages/governed-autonomy/tests
```

One implementation only:

```bash
GOVERNED_AUTONOMY_IMPL=governed_autonomy python -m pytest -q packages/governed-autonomy/tests
GOVERNED_AUTONOMY_IMPL=governed_autonomy_alt python -m pytest -q packages/governed-autonomy/tests
```

These tests are not part of `scripts/run_all_works_tests.py`, so they do not
affect the main AREAS coverage guard. A separate CI job on Python 3.12 and
3.13 is intended to run them (the workflow file needs a `workflow`-scoped
push; it is not in this package commit).

## Layout

```
packages/governed-autonomy/
  pyproject.toml
  README.md
  src/governed_autonomy.py       # canonical v3.1
  src/governed_autonomy_alt.py   # second implementation
  tests/
    conftest.py
    test_governed_autonomy.py
    test_soft_limit.py
    test_extra_ported.py
```
