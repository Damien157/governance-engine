# solvers/ — separate from the governance product

Nothing in this folder is part of the governance engine's pitch or its live
decision path (`GovernedStack.govern()` → mail / calendar / social / tool /
bio). These are solver experiments and sketches, kept because some of them are
useful engineering in their own right.

| File | What it is | On the governance path? |
|------|------------|-------------------------|
| `cdcl.c`, `README_cdcl.md`, `cnf/` | Exact CDCL SAT solver in C (2WL, 1-UIP, VSIDS, Luby) and two smoke formulas | No |
| `hais_3sat.py` | Python DPLL toy | No |
| `unified_control_sketch.py` | Incomplete control sketch | No |
| `hais_osqp_clf_cbf_engine.py`, `governance_engine_osqp_qp.py` | OSQP CLF–CBF sketches | No |

## CDCL solver status (read before citing it)

- `cdcl.c` now carries the **hardened DIMACS parser** (landed in #43). It
  streams input (no line-length limit), grows the clause buffer dynamically,
  treats a SATLIB `%` trailer as end of input, and exits 1 on a non-numeric or
  over-long token or on a clause not terminated by `0`, instead of silently
  reading it as an empty clause (bogus UNSAT). See `README_cdcl.md`.
- `solvers/tests/test_cdcl_advanced.py` (45 tests: the advanced suite plus
  parser regression tests, including an ASan/UBSan pass when available) is
  listed under the `solvers` area in `scripts/run_all_works_tests.py`, so CI
  compiles `cdcl.c` with gcc and runs it.
- **Second parser audit** (`chore/cdcl-binary-and-buffers`): the problem line
  is parsed strictly (`p cnf <vars> <clauses>`, no overflow, no trailing junk,
  at most once, before any clause); the declared clause count must match the
  file (a file truncated at a clause boundary is an error); a `%` end marker
  may only be followed by whitespace and lone `0`s; bare `\r` line endings end
  a line; header lines are never parsed from a truncated copy; allocation
  failure exits 1 instead of crashing. Each has a regression test in
  `TestParserStrictness`.
- There is **no prebuilt binary** in the repo. The stale `solvers/cdcl` from
  the initial import (`fe5a678`, unhardened parser) was deleted and is
  git-ignored, because a binary nothing builds can't be vouched for. Every
  test compiles `cdcl.c` itself with gcc (`tests/test_math_cores.py::TestCDCL`
  and `solvers/tests/`), or uses `CDCL_BIN` if you point it at a build.
  To build by hand: `gcc -O2 -o cdcl cdcl.c`.
- The smoke formulas (`cnf/smoke_sat.cnf` → SAT, `cnf/smoke_unsat.cnf` →
  UNSAT) and the C-vs-Python cross-check in `examples/unified_works.py` (check
  `[1b]`) also run against `cdcl.c`.

`examples/unified_works.py` contains a Python port of the solver and is a demo,
not a test suite.
