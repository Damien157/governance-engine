# CDCL solver (`cdcl.c`)

Exact CDCL SAT decision procedure (2WL, 1-UIP learning, VSIDS, Luby restarts).

Not part of the governance product or its pitch; kept under `solvers/` as separate engineering.

## Status

- **Hardened parser landed:** `cdcl.c` is Damien's hardened version (`parse_fail` / `parse_dimacs`),
  replacing the original file from the initial import (`fe5a678`).
- **Tests:** `solvers/tests/test_cdcl_advanced.py` (Damien's suite: two oracles, metamorphic
  relations, structured families with known counts, robustness, ASan+UBSan pass). The six
  `TestParserDefects` tests fail on the original parser and pass on the hardened one.
  The runner runs it as its own area (`scripts/run_all_works_tests.py`, `EXTRA_PYTEST_DIRS`),
  so CI runs it; the suite compiles `cdcl.c` itself with gcc (and an ASan+UBSan build).
  Without gcc it skips.
- **No prebuilt binary:** the stale tracked `solvers/cdcl` (old parser) was deleted and is
  in `.gitignore`. The smoke tests in `tests/test_math_cores.py` and the advanced suite
  compile `cdcl.c` with gcc (or use `CDCL_BIN`); without gcc they skip.
- **Strict parsing (second audit):** strict `p cnf` line, declared clause count enforced,
  nothing allowed after a `%` marker but `0`s, bare-CR line endings, no truncated header,
  clean exit on allocation failure. See `TestParserStrictness`.
- **Known limits (Damien's review):** no clause deletion and no heap for VSIDS, so it will be
  slow on hard formulas.

**Not** a P vs NP proof — exponential worst case; decides individual CNF instances.

```bash
gcc -O2 -o cdcl cdcl.c          # build locally; never commit the binary
./cdcl cnf/smoke_sat.cnf    # -> SAT
./cdcl cnf/smoke_unsat.cnf  # -> UNSAT
```

Off live `govern()` / mail / calendar path. Distinct from the Python DPLL toy in `solvers/hais_3sat.py`.
