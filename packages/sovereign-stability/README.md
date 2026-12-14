# @haven/sovereign-stability

Fail-closed stability evaluator for a fleet of agents or sensors. One pass over `[H, I, Q, variance]` records gives an energy level, a stress entropy, the H/I/Q correlation structure, a **phase** and a **verdict**, with machine-readable reasons for every verdict that is not `STABLE`.

```ts
import { evaluateStability } from "@haven/sovereign-stability";

const report = evaluateStability(buffer);           // Float64Array, 4 numbers per record
if (report.verdict !== "STABLE") block(report.reasons);
```

## Input

`buffer` is a `Float64Array` of records back to back, `stride` numbers each (default 4). The first four numbers of a record are used; extra numbers are ignored.

| Field | Domain | Meaning |
| --- | --- | --- |
| H | [0, 1] | First signal |
| I | [0, 1] | Integrity (1 = intact) |
| Q | [0, 1] | Third signal |
| variance | [0, 1] | Local variance |

A record outside its domain, or NaN or Infinity, is invalid. **One invalid record makes the whole report `INVALID_INPUT`**, so a broken or tampered sensor is never averaged away.

## Guarantees

These are enforced by the test suite (unit tests, a 4000-buffer property fuzz, and a compiled-output check):

1. **Never throws on data.** Bad data returns `verdict: "INVALID_INPUT"` with one reason. Only invalid *options* throw a `RangeError`, because that is a configuration bug.
2. **Fails closed.** `STABLE` requires all of these:
   - energy below the ceiling;
   - a real stress signal;
   - at least `minStructureSamples` records (default 30);
   - a correlation structure that is not degenerate.

   Anything else is `UNSTABLE`, with reasons.
3. **Finite.** No NaN or Infinity ever appears in a report.
4. **Explained.** `verdict === "STABLE"` exactly when `reasons` is empty.
5. **Deterministic.** The same input and options give the same report. Pass `now` to fix the timestamp too.
6. **Order-independent.** Shuffling the records does not change the verdict.

## Output

| Field | Meaning |
| --- | --- |
| `verdict` | `STABLE`, `UNSTABLE` or `INVALID_INPUT`: the field to act on |
| `reasons` | Why the verdict is not `STABLE` (see below) |
| `warnings` | Worth a look, but the verdict is unchanged |
| `phase` | `LAMINAR`, `TURBULENT`, `SUPERCRITICAL`, `NO_SIGNAL` or `INVALID`: the energy picture only |
| `weightedV`, `baseV` | Energy (scaled by 1e8), with and without the stress/entropy weighting |
| `entropy` | How evenly stress is spread, 0 (one record) to 1 (all equal) |
| `severity` | Mean stress weight per record, 0 to 11 |
| `maxW` | Worst single record's stress weight |
| `corrDet`, `structuralDet` | Correlation and covariance determinants of H, I, Q |
| `structureStatus` | `OK`, `DEGENERATE` or `INSUFFICIENT_DATA` |
| `constantColumns` | Which of H, I, Q did not vary at all |
| `energyBufferPercent` | Headroom below the supercritical ceiling (negative above it) |
| `evaluatorVersion`, `params`, `timestamp` | For the audit record |

`phase` and `verdict` answer different questions. One extreme record makes the phase `TURBULENT` while the verdict can stay `STABLE`, with a `PEAK_RECORD` warning. Act on `verdict`.

### Reason codes

| Code | Verdict | When |
| --- | --- | --- |
| `BAD_BUFFER` | INVALID_INPUT | Not a `Float64Array` |
| `MISALIGNED_BUFFER` | INVALID_INPUT | Length not a multiple of `stride` |
| `TOO_MANY_RECORDS` | INVALID_INPUT | More than `maxRecords` |
| `TOO_FEW_RECORDS` | INVALID_INPUT | Fewer than 2 records |
| `INVALID_RECORDS` | INVALID_INPUT | Any record outside its domain |
| `NON_FINITE_RESULT` | INVALID_INPUT | A computed value was not finite (guard; should not happen) |
| `NO_SIGNAL` | UNSTABLE | Total stress weight is zero: no evidence, not calm |
| `ENERGY_SUPERCRITICAL` | UNSTABLE | `weightedV` at or above 5e8 |
| `STRUCTURE_DEGENERATE` | UNSTABLE | Correlation determinant at or below 0.01 (e.g. copied signals) |
| `STRUCTURE_CONSTANT` | UNSTABLE | H, I and Q all constant: identical or replayed records |
| `STRUCTURE_UNJUDGED` | UNSTABLE | Fewer than `minStructureSamples` records |

Warnings: `ENERGY_TURBULENT` (above 1.5e8), `PEAK_RECORD` (one record's weight above 5), `CONSTANT_COLUMN` (one or two of H, I, Q constant, which a healthy fleet can legitimately do, e.g. integrity exactly 1.0).

## Options

| Option | Default | |
| --- | --- | --- |
| `stride` | 4 | Numbers per record, integer >= 4 |
| `chaosLambda` | 0.5 | Weight of stress and entropy in `weightedV`, in [0, 1000] |
| `minStructureSamples` | 30 | Records needed before structure is judged |
| `allowStableWithoutStructure` | false | Allow `STABLE` for small fleets. Opting in is recorded in `params` |
| `maxRecords` | 5,000,000 | Larger inputs are refused (bounds CPU per call) |
| `now` | `new Date()` | Clock for `timestamp`. A failing clock gives the epoch, never an error |

## Performance

Single pass, constant memory. Node 22 measurements:

| Records | Time |
| --- | --- |
| 100,000 | about 1.4 ms |
| 1,000,000 | about 17 ms |
| 5,000,000 (the cap) | about 100 ms |

Run `npm run bench` on the target machine.

## Scripts

`npm test`, `npm run typecheck`, `npm run build`, `npm run test:dist` (builds, then checks the compiled JS matches the source), `npm run bench`. Tests run on Node 22.6+ with built-in TypeScript stripping. There are no runtime dependencies.

## Limits

- The thresholds (1.5e8, 5e8, 0.01, peak 5, 30 samples) are engineering defaults, not calibrated against real fleet data. Calibrate them on recorded traffic before relying on the verdict.
- The evaluator judges the numbers it is given. It does not authenticate where they came from; pair it with signed telemetry.
- Replay detection (`STRUCTURE_CONSTANT`) catches identical records and records with tiny added noise, up to a standard deviation of about 1e-6. Larger independent noise looks like real data, so robust replay detection needs signed, sequence-numbered telemetry.
