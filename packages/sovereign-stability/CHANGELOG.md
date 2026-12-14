# Changelog

## 2.3.0

Behaviour change (fail-closed):

- **Two constant columns out of three are now unjudged, not `OK`.** With one column varying there is no pair to
  correlate, so the correlation determinant is 1 by construction and said nothing. Structure is now
  `INSUFFICIENT_DATA`, so the fleet is `UNSTABLE / STRUCTURE_UNJUDGED` unless `allowStableWithoutStructure` is
  set. A real fleet like that (for example H and I fixed at 1.0) that should be allowed to pass must set
  `allowStableWithoutStructure: true` on purpose. The `CONSTANT_COLUMN` warning is kept. One constant column
  still leaves a pair and is judged as before. All three constant is unchanged: `STRUCTURE_CONSTANT`,
  `DEGENERATE`, `UNSTABLE`, at any size and even with the opt-in.
- The decision is factored into `judgeStructure()` (exported for tests).

Tests added: two constant columns (UNSTABLE by default, STABLE with the opt-in), one constant column still
judged, the structure floor boundary (`corrDet` exactly at `STRUCTURE_FLOOR` is `DEGENERATE`), and the
last-line non-finite guard, forced by making `Math.log` return NaN.

## 2.2.0

Review of 2.1.0 for fail-open paths and violations of "never throws on data". Each fix has a test in
`test/hardening.test.ts` that fails on 2.1.0.

Fail-open:

- **Options were read through the prototype chain.** With `Object.prototype.allowStableWithoutStructure = true`
  (prototype pollution), or an options object that inherited it, a 5-record fleet was `STABLE` instead of
  `UNSTABLE / STRUCTURE_UNJUDGED`; a polluted `chaosLambda = 0` cut `weightedV` of a supercritical fleet from
  9.5e8 to 9.0e7. Options are now read from own properties only, and an options object whose prototype is not
  `Object.prototype` or `null` throws `RangeError` (the message already said "plain object").

Bugs (guarantee 1, "never throws on data", and stated behaviour):

- A `Float64Array` subclass with a throwing `length` getter made `evaluateStability` throw; a `Proxy` around a
  `Float64Array` threw a `TypeError`. The buffer is now checked and measured with the %TypedArray% intrinsics:
  a Proxy is `BAD_BUFFER`, a subclass is read as the real array.
- A subclass that reported a shorter `length` made the evaluator look at only the first records (2 of 40 in the
  test), hiding the rest. Fixed by the same change.
- A `Float64Array` from another realm (`vm`, an iframe) was refused as `BAD_BUFFER` by `instanceof`. It is now
  evaluated. A `Date` from another realm returned by `now` gave the epoch; it now gives its real timestamp.

Packaging and tests:

- `test/dist.test.ts` imported `dist/` statically, so `npm test` crashed on a fresh clone (the repo ignores
  `dist/`). It also compared dist with src on 1000 random buffers of which 940 were `INVALID_RECORDS` and none
  `STABLE`, so 5 of 11 threshold mutants of `dist/index.js` passed it. It is now `test/compiled/dist.test.ts`, run only
  by `npm run test:dist`, on cases that cover every verdict and reason, plus a version check and a stale-build check;
  it fails on all 11 mutants.
- `typescript` was not a devDependency, so `npm run typecheck`, `build` and `test:dist` failed with
  `tsc: not found` on a clean machine. Added, with a lockfile.
- New tests: energy exactly on the 5e8 and 1.5e8 thresholds, -0, subnormal variance, huge strides, views with a
  `byteOffset`, `SharedArrayBuffer`, resizable and detached buffers, covariance accuracy with an outlier anchor record,
  and `EVALUATOR_VERSION` equals `package.json`.
- README guarantee 6 (order independence) is now worded as "up to rounding": two orders of one fleet gave
  `weightedV` 499999999.9999999 and 500000000, which sit on opposite sides of the ceiling.
- README performance table re-measured.

Not changed (documented in the README limits): an exact-zero `NO_SIGNAL` test, and unknown option names being
ignored.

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
