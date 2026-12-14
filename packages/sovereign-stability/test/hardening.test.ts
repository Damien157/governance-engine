// Hardening tests (v2.2.0): fail-open and "never throws on data" gaps found in the v2.1.0 review.
// Each test in the first two sections FAILS on the v2.1.0 source; see CHANGELOG 2.2.0.
import { test } from "node:test";
import assert from "node:assert/strict";
import * as vm from "node:vm";
import fs from "node:fs";
import path from "node:path";
import { evaluateStability as ev, EVALUATOR_VERSION, STRUCTURE_FLOOR, judgeStructure } from "../src/index.ts";
import { makeRng, mk, makeHealthy, fleet } from "./helpers.ts";

const now = () => new Date(0);
const healthy = (n: number, seed = 11) => mk(fleet(n, makeHealthy(makeRng(seed))));
// Hot fleet: SUPERCRITICAL at the default chaosLambda (weightedV about 9.4e8), ~9e7 with chaosLambda 0.
const hot = (n = 40) => {
  const rnd = makeRng(3);
  return mk(fleet(n, () => [rnd(0, 1), rnd(0.4, 0.6), rnd(0, 1), rnd(0.85, 0.95)]));
};

function withPolluted<T>(props: Record<string, unknown>, fn: () => T): T {
  const proto = Object.prototype as Record<string, unknown>;
  for (const [k, v] of Object.entries(props)) proto[k] = v;
  try {
    return fn();
  } finally {
    for (const k of Object.keys(props)) delete proto[k];
  }
}

// ---- 1. Options are read from the caller's own properties only -------------------------

test("Object.prototype pollution cannot switch on allowStableWithoutStructure", () => {
  const small = healthy(5);
  assert.equal(ev(small, { now }).verdict, "UNSTABLE"); // control, unpolluted
  const r = withPolluted({ allowStableWithoutStructure: true }, () => ev(small, { now }));
  assert.equal(r.verdict, "UNSTABLE");
  assert.deepEqual(r.reasons, ["STRUCTURE_UNJUDGED"]);
  assert.equal(r.params.allowStableWithoutStructure, false);
});

test("Object.prototype pollution cannot lower chaosLambda, maxRecords or minStructureSamples", () => {
  const clean = ev(hot(), { now });
  assert.equal(clean.verdict, "UNSTABLE");
  assert.ok(clean.reasons.includes("ENERGY_SUPERCRITICAL"));
  const r = withPolluted({ chaosLambda: 0, minStructureSamples: 2, maxRecords: 1000 }, () => ev(hot(), { now }));
  assert.deepEqual(r, clean);
  assert.equal(r.params.chaosLambda, 0.5);
  assert.equal(r.params.minStructureSamples, 30);
});

test("Object.prototype pollution of `now` is ignored", () => {
  const r = withPolluted({ now: () => new Date(1_000_000) }, () => ev(healthy(40)));
  assert.notEqual(r.timestamp, new Date(1_000_000).toISOString());
});

test("options that inherit values (Object.create, class getters) are rejected, not half-read", () => {
  const small = healthy(5);
  assert.throws(() => ev(small, Object.create({ allowStableWithoutStructure: true })), RangeError);
  class Opts { get allowStableWithoutStructure() { return true; } }
  assert.throws(() => ev(small, new Opts() as any), RangeError);
});

test("a null-prototype options object and own getters still work, each read once", () => {
  const o = Object.assign(Object.create(null), { chaosLambda: 0.25, now });
  assert.equal(ev(healthy(40), o).params.chaosLambda, 0.25);
  let reads = 0;
  const g = { get stride() { reads++; return 4; } };
  ev(healthy(40), g as any);
  assert.equal(reads, 1);
});

// ---- 2. "Never throws on data": exotic buffers ----------------------------------------

class ThrowingLength extends Float64Array { get length(): number { throw new Error("boom"); } }
class LyingLength extends Float64Array { get length(): number { return 8; } }

test("a Float64Array subclass with a throwing length getter does not throw and is read as the real array", () => {
  const plain = healthy(40);
  const sub = new ThrowingLength(plain.length);
  sub.set(plain);
  assert.deepEqual(ev(sub, { now }), ev(plain, { now }));
});

test("a Float64Array subclass that lies about its length cannot hide records", () => {
  const plain = hot(40);
  const sub = new LyingLength(plain.length);
  sub.set(plain);
  assert.deepEqual(ev(sub, { now }), ev(plain, { now }));
});

test("a Proxy around a Float64Array is BAD_BUFFER, not a TypeError", () => {
  const r = ev(new Proxy(healthy(40), {}) as any, { now });
  assert.equal(r.verdict, "INVALID_INPUT");
  assert.deepEqual(r.reasons, ["BAD_BUFFER"]);
});

test("a Float64Array from another realm is evaluated like a local one", () => {
  const plain = healthy(40);
  const foreign = vm.runInNewContext("new Float64Array(n)", { n: plain.length }) as Float64Array;
  foreign.set(plain);
  assert.equal(foreign instanceof Float64Array, false); // the old instanceof check refused it
  assert.deepEqual(ev(foreign, { now }), ev(plain, { now }));
});

test("views with a byteOffset, SharedArrayBuffer and resizable buffers are read correctly", () => {
  const big = healthy(100);
  const expected = ev(big.slice(4 * 10, 4 * 50), { now });
  assert.deepEqual(ev(new Float64Array(big.buffer, 8 * 4 * 10, 4 * 40), { now }), expected);
  const shared = new Float64Array(new SharedArrayBuffer(8 * 4 * 40));
  shared.set(big.subarray(4 * 10, 4 * 50));
  assert.deepEqual(ev(shared, { now }), expected);
  const rab = new Float64Array(new ArrayBuffer(8 * 4 * 40, { maxByteLength: 8 * 4 * 80 }));
  rab.set(big.subarray(4 * 10, 4 * 50));
  assert.deepEqual(ev(rab, { now }), expected);
});

test("a detached buffer is TOO_FEW_RECORDS, not a throw", () => {
  const b = healthy(40);
  structuredClone(b.buffer, { transfer: [b.buffer] });
  const r = ev(b, { now });
  assert.equal(r.verdict, "INVALID_INPUT");
  assert.deepEqual(r.reasons, ["TOO_FEW_RECORDS"]);
});

// ---- 3. Timestamp ------------------------------------------------------------------------

test("a Date from another realm gives its real timestamp, not the epoch", () => {
  const foreign = vm.runInNewContext("new Date(1700000000000)") as Date;
  assert.equal(foreign instanceof Date, false);
  assert.equal(ev(healthy(40), { now: () => foreign }).timestamp, "2023-11-14T22:13:20.000Z");
});

test("invalid dates and throwing clocks still give the epoch", () => {
  for (const bad of [() => new Date(NaN), () => { throw new Error("x"); }, () => "x" as any, () => null as any]) {
    assert.equal(ev(healthy(40), { now: bad }).timestamp, "1970-01-01T00:00:00.000Z");
  }
});

// ---- 4. Behaviour that held before and must keep holding -------------------------------

test("-0 inputs give exactly the same report as +0 inputs", () => {
  const a = ev(new Float64Array(160).fill(-0), { now });
  const b = ev(new Float64Array(160), { now });
  assert.deepEqual(a, b); // strict: Object.is, so -0 would differ from 0
});

test("subnormal and extreme-but-valid values stay finite and never throw", () => {
  for (const v of [5e-324, 2.2250738585072014e-308, 1 - 1.1102230246251565e-16, 1e-300]) {
    const r = ev(mk(fleet(40, makeHealthy(makeRng(2))).map((x) => [x[0], x[1], x[2], v])), { now });
    for (const n of [r.baseV, r.weightedV, r.entropy, r.severity, r.corrDet, r.structuralDet, r.energyBufferPercent]) {
      assert.ok(Number.isFinite(n), `variance ${v}: ${n}`);
    }
  }
});

test("huge but valid strides and option extremes are handled without throwing", () => {
  for (const stride of [2 ** 31, 2 ** 53, 1e300]) {
    assert.equal(ev(new Float64Array(8), { stride, now }).verdict, "INVALID_INPUT");
  }
  assert.equal(ev(healthy(40), { minStructureSamples: 1e308, now }).verdict, "UNSTABLE");
  assert.equal(ev(healthy(40), { chaosLambda: 1000, now }).params.chaosLambda, 1000);
});

test("covariance stays accurate with an outlier anchor record and a tight cluster (shifted sums)", () => {
  const n = 200_000;
  const rnd = makeRng(4);
  const recs = Array.from({ length: n }, (_, i) =>
    i === 0 ? [0, 0, 0, 0.02] : [0.9999 + rnd(0, 1e-5), 0.9999 + rnd(0, 1e-5), 0.9999 + rnd(0, 1e-5), 0.02]);
  const r = ev(mk(recs), { now });
  const m = [0, 0, 0];
  for (const x of recs) for (let k = 0; k < 3; k++) m[k] += x[k] / n;
  const cov = (a: number, b: number) => recs.reduce((s, x) => s + (x[a] - m[a]) * (x[b] - m[b]), 0) / n;
  assert.ok(Math.abs(r.tensor.covHH - cov(0, 0)) / cov(0, 0) < 1e-6);
  assert.ok(Math.abs(r.tensor.covHI - cov(0, 1)) / cov(0, 1) < 1e-6);
});

test("record order changes weightedV by rounding only (README guarantee 6, as worded)", () => {
  const rnd = makeRng(8);
  const recs = fleet(500, () => [rnd(0, 1), rnd(0.5, 1), rnd(0, 1), rnd(0, 0.9)]);
  const ref = ev(mk(recs), { now });
  for (let t = 0; t < 50; t++) {
    const shuffled = [...recs];
    for (let i = shuffled.length - 1; i > 0; i--) {
      const j = Math.floor(rnd(0, 1) * (i + 1));
      [shuffled[i], shuffled[j]] = [shuffled[j], shuffled[i]];
    }
    const r = ev(mk(shuffled), { now });
    assert.ok(Math.abs(r.weightedV - ref.weightedV) / ref.weightedV < 1e-12);
    assert.ok(Math.abs(r.corrDet - ref.corrDet) < 1e-9);
  }
});

test("energy exactly on a threshold: at the ceiling is SUPERCRITICAL, at the turbulent bound is not yet a warning", () => {
  // variance 1, integrity 1, 64 records: entropy is exactly 1, so weightedV = 1e8 * (1 + 20 * chaosLambda).
  const rnd = makeRng(1);
  const buf = mk(fleet(64, () => [rnd(0, 1), 1, rnd(0, 1), 1]));
  const atCeiling = ev(buf, { chaosLambda: 0.2, now });
  assert.equal(atCeiling.weightedV, 500_000_000);
  assert.equal(atCeiling.verdict, "UNSTABLE");
  assert.deepEqual(atCeiling.reasons, ["ENERGY_SUPERCRITICAL"]);
  const atTurbulent = ev(buf, { chaosLambda: 0.025, now });
  assert.equal(atTurbulent.weightedV, 150_000_000);
  assert.equal(atTurbulent.verdict, "STABLE");
  assert.ok(!atTurbulent.warnings.includes("ENERGY_TURBULENT"));
});

// ---- 5. Packaging ----------------------------------------------------------------------

test("EVALUATOR_VERSION matches package.json", () => {
  const pkg = JSON.parse(fs.readFileSync(path.resolve(import.meta.dirname, "../package.json"), "utf8"));
  assert.equal(EVALUATOR_VERSION, pkg.version);
});


// ---------------------------------------------------------------------------
// Two constant columns, the structure floor boundary, the non-finite guard
// ---------------------------------------------------------------------------

test("two constant columns leave structure unjudged: not STABLE by default", () => {
  const rnd = makeRng(11);
  const recs = fleet(40, () => [0.5, 1.0, rnd(0, 1), rnd(0.001, 0.05)]);   // H and I fixed, Q varies
  const r = ev(mk(recs));
  assert.deepEqual(r.constantColumns, ["H", "I"]);
  assert.equal(r.corrDet, 1);                       // vacuous: no pair to correlate
  assert.equal(r.structureStatus, "INSUFFICIENT_DATA");
  assert.equal(r.verdict, "UNSTABLE");
  assert.ok(r.reasons.includes("STRUCTURE_UNJUDGED"));
  assert.ok(r.warnings.includes("CONSTANT_COLUMN"));
  // The operator can accept unjudged structure explicitly.
  const ok = ev(mk(recs), { allowStableWithoutStructure: true });
  assert.equal(ok.verdict, "STABLE");
});

test("one constant column is still judged (a pair remains)", () => {
  const rnd = makeRng(12);
  const r = ev(mk(fleet(40, () => [rnd(0, 1), 1.0, rnd(0, 1), rnd(0.001, 0.05)])));
  assert.deepEqual(r.constantColumns, ["I"]);
  assert.equal(r.structureStatus, "OK");
});

test("structure floor: corrDet exactly at STRUCTURE_FLOOR is DEGENERATE, just above is OK", () => {
  assert.equal(judgeStructure(STRUCTURE_FLOOR, 0, 100, 30), "DEGENERATE");
  assert.equal(judgeStructure(STRUCTURE_FLOOR + 1e-12, 0, 100, 30), "OK");
  assert.equal(judgeStructure(0, 0, 100, 30), "DEGENERATE");
  assert.equal(judgeStructure(1, 3, 100, 30), "DEGENERATE");          // all constant, any size
  assert.equal(judgeStructure(1, 3, 2, 30), "DEGENERATE");
  assert.equal(judgeStructure(1, 2, 100, 30), "INSUFFICIENT_DATA");   // two constant
  assert.equal(judgeStructure(1, 1, 100, 30), "OK");
  assert.equal(judgeStructure(1, 0, 29, 30), "INSUFFICIENT_DATA");    // too few records
});

test("the last-line non-finite guard turns a NaN result into INVALID_INPUT", () => {
  const rnd = makeRng(13);
  const buf = mk(fleet(40, makeHealthy(rnd)));
  assert.equal(ev(buf).verdict, "STABLE");
  const realLog = Math.log;
  try {
    Math.log = () => NaN;                            // force NaN into the entropy term
    const r = ev(buf);
    assert.equal(r.verdict, "INVALID_INPUT");
    assert.deepEqual(r.reasons, ["NON_FINITE_RESULT"]);
  } finally {
    Math.log = realLog;
  }
});
