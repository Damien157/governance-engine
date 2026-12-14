# Changelog

## 2.1.0

Merged with the other implementation (its v1.0.0), keeping one copy:

- Kept this version's constant-column detection (spread at or below 1e-12 in variance, not exact
  equality). Exact equality let replayed records with 1e-9 noise pass as STABLE; tests now pin that.
- Identical records are UNSTABLE at any fleet size, including with `allowStableWithoutStructure`
  (the other version returned STABLE for 5 identical records in that mode).
- `structureStatus` is DEGENERATE whenever STRUCTURE_CONSTANT applies (the other version said OK).
- From the other version: options that are not a plain object throw RangeError (was TypeError);
  its layout (`src/index.ts`, `dist/index.js`), its type names as aliases (`StabilityReport`,
  `EvaluateOptions`, `ChannelName`, `NormalizedParams`, `DEFAULT_STRIDE`,
  `DEFAULT_MIN_STRUCTURE_SAMPLES`), and its 13 tests, unchanged (`test/stability.test.ts`).
- 51 tests pass.

Limit: replay detection is a spread threshold. Noise with a standard deviation above about 1e-6
gets past it, because independent noise looks like real uncorrelated data. Robust replay
detection needs signed, sequence-numbered telemetry, not statistics.

## 2.0.0

Behaviour changes from v1 (all toward failing closed):

- **Identical records are degenerate.** When H, I and Q are all constant (replayed or spoofed records), the structure is now `DEGENERATE` and the verdict `UNSTABLE`. v1 reported correlation determinant 1, `OK` and `STABLE`.
- **Variance is bounded to [0, 1].** Larger values are invalid records. v1 accepted them; 1e300 produced NaN in the report.
- **Small fleets are not STABLE by default.** Below `minStructureSamples` (30), the verdict is `UNSTABLE` / `STRUCTURE_UNJUDGED`. v1 treated unjudged structure as safe. Opt back in with `allowStableWithoutStructure: true`.
- **A misaligned buffer returns `INVALID_INPUT`** (`MISALIGNED_BUFFER`) instead of throwing. Only invalid options throw.

New:

- `evaluateStability(buffer, options)`, with an options object. `evaluateSovereignStability_Haven(buffer, stride, chaosLambda)` is kept and uses the defaults.
- `reasons` and `warnings` codes, `constantColumns`, `evaluatorVersion`, `params`.
- A guarantee that no non-finite number reaches a report (final guard: `NON_FINITE_RESULT`).
- A `maxRecords` cap (default 5,000,000), and an injectable `now` clock.
- Tests: 33 unit and property tests (a 4000-buffer fuzz, an order-independence check, and comparison against a two-pass covariance), a check that the compiled output matches the source, and a benchmark.
