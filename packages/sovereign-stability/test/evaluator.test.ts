import { test } from "node:test";
import assert from "node:assert/strict";
import {
  evaluateStability as ev,
  evaluateSovereignStability_Haven,
  MIN_STRUCTURE_SAMPLES,
  EVALUATOR_VERSION,
  type SovereignReportHaven,
} from "../src/index.ts";
import { makeRng, mk, fleet, makeHealthy } from "./helpers.ts";

const FIXED = () => new Date("2026-12-09T12:00:00.000Z");
const NUMERIC = ["baseV", "weightedV", "entropy", "severity", "maxW", "structuralDet",
  "corrDet", "energyBufferPercent"] as const;

export function assertAllFinite(r: SovereignReportHaven) {
  for (const k of NUMERIC) assert.ok(Number.isFinite(r[k]), `${k} = ${r[k]}`);
  for (const [k, v] of Object.entries(r.tensor)) assert.ok(Number.isFinite(v), `tensor.${k} = ${v}`);
}

// ------------------------------------------------------------- fail closed

test("zero-weight fleet (every w === 0) is NO_SIGNAL / UNSTABLE, never calm, never NaN", () => {
  const rnd = makeRng(1);
  const r = ev(mk(fleet(40, () => [rnd(0, 1), 1.0, rnd(0, 1), 0])));
  assert.equal(r.phase, "NO_SIGNAL");
  assert.equal(r.verdict, "UNSTABLE");
  assert.ok(r.reasons.includes("NO_SIGNAL"));
  assert.equal(r.entropy, 0);
  assert.equal(r.severity, 0);
  assert.equal(r.weightedV, 0);
  assertAllFinite(r);
});

test("empty buffer and a single record are INVALID_INPUT / TOO_FEW_RECORDS", () => {
  for (const b of [new Float64Array(0), new Float64Array([0.5, 0.9, 0.5, 0.01])]) {
    const r = ev(b);
    assert.equal(r.verdict, "INVALID_INPUT");
    assert.deepEqual(r.reasons, ["TOO_FEW_RECORDS"]);
  }
});

test("misaligned buffer is INVALID_INPUT, not a throw", () => {
  const r = ev(new Float64Array(5));
  assert.equal(r.verdict, "INVALID_INPUT");
  assert.deepEqual(r.reasons, ["MISALIGNED_BUFFER"]);
});

test("a non-Float64Array buffer is INVALID_INPUT / BAD_BUFFER", () => {
  for (const b of [[0.5, 0.9, 0.5, 0.01], new Float32Array(8), null, "x"] as any[]) {
    assert.deepEqual(ev(b).reasons, ["BAD_BUFFER"]);
  }
});

test("too many records are refused before any work", () => {
  const r = ev(new Float64Array(4 * 11), { maxRecords: 10 });
  assert.deepEqual(r.reasons, ["TOO_MANY_RECORDS"]);
});

for (const [name, rec] of [
  ["NaN", [NaN, 0.9, 0.5, 0.01]],
  ["Infinity", [0.5, 0.9, 0.5, Infinity]],
  ["negative variance", [0.5, 0.9, 0.5, -0.01]],
  ["variance above 1", [0.5, 0.9, 0.5, 1.01]],
  ["huge variance", [0.5, 0.9, 0.5, 1e300]],
  ["integrity above 1", [0.5, 1.2, 0.5, 0.01]],
  ["h below 0", [-0.1, 0.9, 0.5, 0.01]],
  ["q above 1", [0.5, 0.9, 1.01, 0.01]],
] as const) {
  test(`one invalid record (${name}) among 40 makes the report INVALID_INPUT, all finite`, () => {
    const r = ev(mk([...fleet(39, makeHealthy(makeRng(2))), [...rec]]));
    assert.equal(r.verdict, "INVALID_INPUT");
    assert.deepEqual(r.reasons, ["INVALID_RECORDS"]);
    assert.equal(r.invalidRecords, 1);
    assertAllFinite(r);
  });
}

test("40 identical records (replay / spoof) are DEGENERATE / UNSTABLE", () => {
  const r = ev(mk(fleet(40, () => [0.5, 0.95, 0.5, 0.02])));
  assert.equal(r.structureStatus, "DEGENERATE");
  assert.deepEqual(r.constantColumns, ["H", "I", "Q"]);
  assert.ok(r.reasons.includes("STRUCTURE_CONSTANT"));
  assert.equal(r.verdict, "UNSTABLE");
});

test("identical records are caught even below the structure sample size", () => {
  const r = ev(mk(fleet(3, () => [0.5, 0.95, 0.5, 0.02])));
  assert.ok(r.reasons.includes("STRUCTURE_CONSTANT"));
});

test("one constant column (integrity exactly 1.0) is only a warning: a healthy fleet can do that", () => {
  const rnd = makeRng(6);
  const r = ev(mk(fleet(40, () => [rnd(0, 1), 1.0, rnd(0, 1), rnd(0.001, 0.05)])));
  assert.deepEqual(r.constantColumns, ["I"]);
  assert.ok(r.warnings.includes("CONSTANT_COLUMN"));
  assert.equal(r.verdict, "STABLE");
});

test(`fewer than ${MIN_STRUCTURE_SAMPLES} records never yields STABLE by default`, () => {
  const r = ev(mk([[0.1, 0.95, 0.2, 0.01], [0.2, 0.96, 0.1, 0.02]]));
  assert.equal(r.structureStatus, "INSUFFICIENT_DATA");
  assert.deepEqual(r.reasons, ["STRUCTURE_UNJUDGED"]);
  assert.equal(r.verdict, "UNSTABLE");
});

test("allowStableWithoutStructure opts small fleets back in, explicitly", () => {
  const r = ev(mk([[0.1, 0.95, 0.2, 0.01], [0.2, 0.96, 0.1, 0.02]]), { allowStableWithoutStructure: true });
  assert.equal(r.verdict, "STABLE");
  assert.equal(r.params.allowStableWithoutStructure, true);
});

test("minStructureSamples is configurable", () => {
  const recs = fleet(10, makeHealthy(makeRng(7)));
  assert.equal(ev(mk(recs)).verdict, "UNSTABLE");
  assert.equal(ev(mk(recs), { minStructureSamples: 10 }).verdict, "STABLE");
});

// ------------------------------------------------------------- normal behaviour

test("healthy seeded fleet is LAMINAR / STABLE, finite, no reasons", () => {
  const r = ev(mk(fleet(40, makeHealthy(makeRng(42)))));
  assert.equal(r.phase, "LAMINAR");
  assert.equal(r.verdict, "STABLE");
  assert.equal(r.structureStatus, "OK");
  assert.deepEqual(r.reasons, []);
  assert.equal(r.evaluatorVersion, EVALUATOR_VERSION);
  assertAllFinite(r);
});

test("reports are fully deterministic with an injected clock", () => {
  const a = ev(mk(fleet(40, makeHealthy(makeRng(42)))), { now: FIXED });
  const b = ev(mk(fleet(40, makeHealthy(makeRng(42)))), { now: FIXED });
  assert.deepEqual(a, b);
  assert.equal(a.timestamp, "2026-12-09T12:00:00.000Z");
});

test("a broken clock does not break the evaluation", () => {
  const r = ev(mk(fleet(40, makeHealthy(makeRng(42)))), { now: () => { throw new Error("clock"); } });
  assert.equal(r.verdict, "STABLE");
  assert.equal(r.timestamp, "1970-01-01T00:00:00.000Z");
});

test("entropy is ~1 for equal weights and low when one record dominates", () => {
  const rnd = makeRng(3);
  const even = ev(mk(fleet(40, () => [rnd(0, 1), 0.9, rnd(0, 1), 0.01])));
  assert.ok(even.entropy > 0.999, `even entropy ${even.entropy}`);
  const dominated = ev(mk([...fleet(39, () => [rnd(0, 1), 1.0, rnd(0, 1), 1e-9]), [0.5, 0.5, 0.5, 0.9]]));
  assert.ok(dominated.entropy < 0.1, `dominated entropy ${dominated.entropy}`);
});

test("high energy is SUPERCRITICAL / UNSTABLE with a negative buffer", () => {
  const rnd = makeRng(8);
  const r = ev(mk(fleet(40, () => [rnd(0, 1), rnd(0.1, 0.3), rnd(0, 1), rnd(0.85, 0.95)])));
  assert.equal(r.phase, "SUPERCRITICAL");
  assert.ok(r.reasons.includes("ENERGY_SUPERCRITICAL"));
  assert.ok(r.energyBufferPercent < 0);
});

test("copied columns (h === q) are DEGENERATE / UNSTABLE", () => {
  const rnd = makeRng(4);
  const r = ev(mk(fleet(40, () => { const x = rnd(0, 1); return [x, rnd(0.9, 1), x, rnd(0.001, 0.05)]; })));
  assert.equal(r.structureStatus, "DEGENERATE");
  assert.ok(r.reasons.includes("STRUCTURE_DEGENERATE"));
});

test("one peak record: TURBULENT phase, STABLE verdict, PEAK_RECORD warning", () => {
  const r = ev(mk([...fleet(39, makeHealthy(makeRng(5))), [0.5, 0.5, 0.5, 0.5]]));
  assert.equal(r.phase, "TURBULENT");
  assert.equal(r.verdict, "STABLE");
  assert.deepEqual(r.warnings, ["PEAK_RECORD"]);
});

test("stride > 4 ignores the extra fields", () => {
  const recs = fleet(40, makeHealthy(makeRng(9)));
  const a = ev(mk(recs), { now: FIXED });
  const b = ev(mk(recs.map((x) => [...x, 123, -5])), { stride: 6, now: FIXED });
  assert.deepEqual({ ...a, params: null }, { ...b, params: null });
});

test("the v1 entry point behaves like evaluateStability with defaults", () => {
  const buf = mk(fleet(40, makeHealthy(makeRng(10))));
  const a = evaluateSovereignStability_Haven(buf);
  const b = ev(buf);
  assert.deepEqual({ ...a, timestamp: "" }, { ...b, timestamp: "" });
});

test("invalid options throw RangeError (configuration errors are loud)", () => {
  const buf = new Float64Array(8);
  for (const o of [{ stride: 3 }, { stride: 4.5 }, { chaosLambda: -1 }, { chaosLambda: NaN },
    { chaosLambda: 1e9 }, { minStructureSamples: 1 }, { maxRecords: 0 },
    { allowStableWithoutStructure: "yes" }, { now: 5 }] as any[]) {
    assert.throws(() => ev(buf, o), RangeError, JSON.stringify(o));
  }
});

// ------------------------------------------------------------- from the cross-check with the other version

test("replayed records with tiny added noise are still STRUCTURE_CONSTANT", () => {
  // Exact-equality constant detection misses this: 1e-9 jitter makes every
  // value "different" while the fleet is still one record copied 50 times.
  for (const jitter of [1e-12, 1e-9, 1e-7]) {
    const rnd = makeRng(11);
    const r = ev(mk(fleet(50, () => [0.4 + jitter * rnd(0, 1), 0.9 + jitter * rnd(0, 1), 0.6 + jitter * rnd(0, 1), 0.02])));
    assert.ok(r.reasons.includes("STRUCTURE_CONSTANT"), `jitter ${jitter}: ${r.reasons}`);
    assert.equal(r.structureStatus, "DEGENERATE");
  }
});

test("identical records stay UNSTABLE even when small fleets are allowed", () => {
  const r = ev(mk(fleet(5, () => [0.4, 0.9, 0.6, 0.02])), { allowStableWithoutStructure: true });
  assert.equal(r.verdict, "UNSTABLE");
  assert.ok(r.reasons.includes("STRUCTURE_CONSTANT"));
});

test("structureStatus never says OK when the verdict cites a structure reason", () => {
  const r = ev(mk(fleet(50, () => [0.4, 0.9, 0.6, 0.02])));
  assert.notEqual(r.structureStatus, "OK");
});

test("options that are not a plain object throw RangeError", () => {
  for (const o of [null, [], 5, "x"] as any[]) {
    assert.throws(() => ev(new Float64Array(8), o), RangeError);
  }
});
