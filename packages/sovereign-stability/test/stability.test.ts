import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { pathToFileURL } from "node:url";
import {
  evaluateStability,
  PEAK_W_BOUND,
  SOVEREIGN_BOUND,
  TURBULENT_BOUND,
  type StabilityReport,
} from "../src/index.ts";

function makeRng(initialSeed = 42) {
  let seed = initialSeed >>> 0;
  return (min = 0, max = 1): number => {
    seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0;
    return min + (seed / 0x1_0000_0000) * (max - min);
  };
}

const mk = (recs: number[][]): Float64Array => new Float64Array(recs.flat());

function assertFiniteReport(r: StabilityReport) {
  for (const key of [
    "validRecords",
    "invalidRecords",
    "baseV",
    "weightedV",
    "entropy",
    "severity",
    "maxW",
    "corrDet",
    "structuralDet",
    "energyBufferPercent",
  ] as const) {
    assert.ok(Number.isFinite(r[key]), `Expected ${key} to be finite, got ${r[key]}`);
  }
  for (const [k, v] of Object.entries(r.tensor)) {
    assert.ok(Number.isFinite(v), `Expected tensor.${k} to be finite, got ${v}`);
  }
  if (r.verdict === "STABLE") {
    assert.strictEqual(r.reasons.length, 0);
  } else {
    assert.ok(r.reasons.length > 0);
  }
}

test("healthy fleet with varied signals is LAMINAR and STABLE", () => {
  const rnd = makeRng(101);
  const buf = mk(
    Array.from({ length: 100 }, () => [rnd(0, 1), rnd(0.9, 1), rnd(0, 1), rnd(0, 0.05)])
  );
  const r = evaluateStability(buf);
  assertFiniteReport(r);
  assert.strictEqual(r.verdict, "STABLE");
  assert.strictEqual(r.phase, "LAMINAR");
  assert.strictEqual(r.structureStatus, "OK");
  assert.deepStrictEqual(r.reasons, []);
  assert.deepStrictEqual(r.warnings, []);
});

test("healthy fleet with constant integrity = 1.0 stays STABLE with CONSTANT_COLUMN warning", () => {
  const rnd = makeRng(102);
  const buf = mk(
    Array.from({ length: 100 }, () => [rnd(0, 1), 1.0, rnd(0, 1), rnd(0, 0.05)])
  );
  const r = evaluateStability(buf);
  assertFiniteReport(r);
  assert.strictEqual(r.verdict, "STABLE");
  assert.strictEqual(r.phase, "LAMINAR");
  assert.deepStrictEqual(r.constantColumns, ["I"]);
  assert.ok(r.warnings.includes("CONSTANT_COLUMN"));
});

test("zero total weight (all w === 0) fails closed with NO_SIGNAL", () => {
  const rnd = makeRng(103);
  const buf = mk(Array.from({ length: 50 }, () => [rnd(0, 1), 1.0, rnd(0, 1), 0]));
  const r = evaluateStability(buf);
  assertFiniteReport(r);
  assert.strictEqual(r.verdict, "UNSTABLE");
  assert.strictEqual(r.phase, "NO_SIGNAL");
  assert.ok(r.reasons.includes("NO_SIGNAL"));
});

test("small fleet (< minStructureSamples) fails closed by default, passes with allowStableWithoutStructure", () => {
  const buf = mk([
    [0.1, 0.9, 0.3, 0.02],
    [0.8, 0.95, 0.7, 0.03],
  ]); // 2 records: smallest valid input

  const defaultReport = evaluateStability(buf);
  assertFiniteReport(defaultReport);
  assert.strictEqual(defaultReport.verdict, "UNSTABLE");
  assert.strictEqual(defaultReport.structureStatus, "INSUFFICIENT_DATA");
  assert.deepStrictEqual(defaultReport.reasons, ["STRUCTURE_UNJUDGED"]);

  const optedIn = evaluateStability(buf, { allowStableWithoutStructure: true });
  assertFiniteReport(optedIn);
  assert.strictEqual(optedIn.verdict, "STABLE");
  assert.strictEqual(optedIn.params.allowStableWithoutStructure, true);
});

test("single extreme record sets phase TURBULENT and PEAK_RECORD warning while verdict stays STABLE", () => {
  const rnd = makeRng(104);
  const recs = Array.from({ length: 100 }, () => [rnd(0, 1), rnd(0.95, 1), rnd(0, 1), rnd(0, 0.02)]);
  recs[0] = [0.5, 0, 0.5, 1]; // w = 11 > PEAK_W_BOUND (5)
  const r = evaluateStability(mk(recs));
  assertFiniteReport(r);
  assert.strictEqual(r.phase, "TURBULENT");
  assert.strictEqual(r.verdict, "STABLE");
  assert.ok(r.maxW > PEAK_W_BOUND);
  assert.ok(r.warnings.includes("PEAK_RECORD"));
});

test("broad moderate stress triggers ENERGY_TURBULENT warning", () => {
  const rnd = makeRng(105);
  const buf = mk(
    Array.from({ length: 100 }, () => [rnd(0, 1), rnd(0.25, 0.35), rnd(0, 1), rnd(0.45, 0.55)])
  );
  const r = evaluateStability(buf);
  assertFiniteReport(r);
  assert.strictEqual(r.phase, "TURBULENT");
  assert.ok(r.weightedV > TURBULENT_BOUND && r.weightedV < SOVEREIGN_BOUND);
  assert.ok(r.warnings.includes("ENERGY_TURBULENT"));
});

test("broad severe stress triggers ENERGY_SUPERCRITICAL and UNSTABLE", () => {
  const rnd = makeRng(106);
  const buf = mk(
    Array.from({ length: 100 }, () => [rnd(0, 1), rnd(0, 0.02), rnd(0, 1), rnd(0.98, 1)])
  );
  const r = evaluateStability(buf);
  assertFiniteReport(r);
  assert.strictEqual(r.phase, "SUPERCRITICAL");
  assert.strictEqual(r.verdict, "UNSTABLE");
  assert.ok(r.weightedV >= SOVEREIGN_BOUND);
  assert.ok(r.energyBufferPercent < 0);
  assert.ok(r.reasons.includes("ENERGY_SUPERCRITICAL"));
});

test("collinear H, I, Q triggers STRUCTURE_DEGENERATE", () => {
  const rnd = makeRng(107);
  const buf = mk(
    Array.from({ length: 100 }, () => {
      const x = rnd(0, 1);
      return [x, 0.9 + 0.1 * x, x, 0.01];
    })
  );
  const r = evaluateStability(buf);
  assertFiniteReport(r);
  assert.strictEqual(r.structureStatus, "DEGENERATE");
  assert.strictEqual(r.verdict, "UNSTABLE");
  assert.ok(r.reasons.includes("STRUCTURE_DEGENERATE"));
});

test("identical / replayed records trigger STRUCTURE_CONSTANT", () => {
  const buf = mk(Array.from({ length: 50 }, () => [0.4, 0.9, 0.6, 0.02]));
  const r = evaluateStability(buf);
  assertFiniteReport(r);
  assert.strictEqual(r.verdict, "UNSTABLE");
  assert.deepStrictEqual(r.constantColumns, ["H", "I", "Q"]);
  assert.ok(r.reasons.includes("STRUCTURE_CONSTANT"));
});

test("extra stride columns beyond 4 are ignored", () => {
  const rnd = makeRng(108);
  const recs = Array.from({ length: 40 }, () => [rnd(0, 1), rnd(0.9, 1), rnd(0, 1), rnd(0, 0.05)]);
  const stride4 = mk(recs);
  const stride6 = new Float64Array(recs.length * 6);
  for (let i = 0; i < recs.length; i++) {
    stride6.set(recs[i], i * 6);
    stride6[i * 6 + 4] = Number.NaN; // ignored extra slot
    stride6[i * 6 + 5] = 999999;     // ignored extra slot
  }
  const fixedNow = () => new Date("2026-01-01T00:00:00.000Z");
  const r4 = evaluateStability(stride4, { stride: 4, now: fixedNow });
  const r6 = evaluateStability(stride6, { stride: 6, now: fixedNow });
  assert.strictEqual(r4.verdict, r6.verdict);
  assert.strictEqual(r4.weightedV, r6.weightedV);
  assert.strictEqual(r4.corrDet, r6.corrDet);
});

test("all INVALID_INPUT reason codes and invalid option RangeErrors", () => {
  // BAD_BUFFER
  assert.deepStrictEqual(
    evaluateStability([0.1, 0.9, 0.1, 0.01] as unknown as Float64Array).reasons,
    ["BAD_BUFFER"]
  );
  // MISALIGNED_BUFFER
  assert.deepStrictEqual(evaluateStability(new Float64Array(5)).reasons, ["MISALIGNED_BUFFER"]);
  // TOO_FEW_RECORDS (0 and 1 record)
  assert.deepStrictEqual(evaluateStability(new Float64Array(0)).reasons, ["TOO_FEW_RECORDS"]);
  assert.deepStrictEqual(
    evaluateStability(new Float64Array([0.5, 0.9, 0.5, 0.01])).reasons,
    ["TOO_FEW_RECORDS"]
  );
  // TOO_MANY_RECORDS
  assert.deepStrictEqual(
    evaluateStability(new Float64Array(12), { maxRecords: 2 }).reasons,
    ["TOO_MANY_RECORDS"]
  );
  // INVALID_RECORDS (NaN, Infinity, < 0, > 1)
  for (const bad of [
    [Number.NaN, 0.9, 0.5, 0.01],
    [0.5, Number.POSITIVE_INFINITY, 0.5, 0.01],
    [0.5, -0.1, 0.5, 0.01],
    [0.5, 1.1, 0.5, 0.01],
    [1.5, 0.9, 0.5, 0.01],
    [0.5, 0.9, -0.01, 0.01],
    [0.5, 0.9, 0.5, -0.001],
    [0.5, 0.9, 0.5, 1.001],
  ]) {
    const r = evaluateStability(mk([[0.2, 0.9, 0.3, 0.01], bad]));
    assert.strictEqual(r.verdict, "INVALID_INPUT");
    assert.deepStrictEqual(r.reasons, ["INVALID_RECORDS"]);
    assert.strictEqual(r.invalidRecords, 1);
  }

  // Failing clock falls back to epoch without throwing
  const epochReport = evaluateStability(mk([[0.2, 0.9, 0.3, 0.01], [0.4, 0.8, 0.6, 0.02]]), {
    now: () => {
      throw new Error("clock broken");
    },
  });
  assert.strictEqual(epochReport.timestamp, "1970-01-01T00:00:00.000Z");

  // Configuration errors throw RangeError
  const validBuf = new Float64Array(8);
  assert.throws(() => evaluateStability(validBuf, { stride: 3 }), RangeError);
  assert.throws(() => evaluateStability(validBuf, { stride: 4.5 }), RangeError);
  assert.throws(() => evaluateStability(validBuf, { chaosLambda: -1 }), RangeError);
  assert.throws(() => evaluateStability(validBuf, { chaosLambda: 1001 }), RangeError);
  assert.throws(() => evaluateStability(validBuf, { minStructureSamples: 1 }), RangeError);
  assert.throws(() => evaluateStability(validBuf, { maxRecords: 1 }), RangeError);
});

test("4,000-buffer property fuzz: finite outputs, STABLE <-> empty reasons, and shuffle invariance", () => {
  const rnd = makeRng(2026);
  const fixedNow = () => new Date("2026-12-09T00:00:00.000Z");

  for (let trial = 0; trial < 4000; trial++) {
    const n = Math.floor(rnd(0, 60));
    const injectBad = rnd() < 0.15;
    const recs: number[][] = [];

    for (let i = 0; i < n; i++) {
      if (injectBad && i === Math.floor(n / 2)) {
        const badChoices = [Number.NaN, Number.POSITIVE_INFINITY, -0.5, 1.5];
        const row = [rnd(), rnd(), rnd(), rnd()];
        row[Math.floor(rnd(0, 4))] = badChoices[Math.floor(rnd(0, 4))];
        recs.push(row);
      } else {
        // Mix normal, zero-weight, constant-column, and high-stress regimes
        const mode = trial % 4;
        if (mode === 0) recs.push([rnd(), rnd(), rnd(), rnd()]);
        else if (mode === 1) recs.push([rnd(), 1, rnd(), 0]);
        else if (mode === 2) recs.push([0.5, 0.5, 0.5, rnd()]);
        else recs.push([rnd(), rnd(0.95, 1), rnd(), rnd(0, 0.04)]);
      }
    }

    const buf = mk(recs);
    const r1 = evaluateStability(buf, { now: fixedNow });
    assertFiniteReport(r1);

    // Determinism check
    const r2 = evaluateStability(buf, { now: fixedNow });
    assert.deepStrictEqual(r1, r2);

    // Order-independence (shuffle records and verify verdict & reasons match)
    if (n >= 2) {
      const shuffled = recs.slice();
      for (let i = shuffled.length - 1; i > 0; i--) {
        const j = Math.floor(rnd(0, i + 1));
        [shuffled[i], shuffled[j]] = [shuffled[j], shuffled[i]];
      }
      const rShuffled = evaluateStability(mk(shuffled), { now: fixedNow });
      assert.strictEqual(rShuffled.verdict, r1.verdict);
      assert.deepStrictEqual(rShuffled.reasons, r1.reasons);
      assert.strictEqual(rShuffled.phase, r1.phase);
    }
  }
});

test("compiled dist/index.js matches src/index.ts when built", async (t) => {
  const distPath = path.resolve(import.meta.dirname, "../dist/index.js");
  if (!fs.existsSync(distPath)) {
    t.skip("dist/index.js not built yet; run npm run build first");
    return;
  }

  const distMod = await import(pathToFileURL(distPath).href);
  const rnd = makeRng(999);
  const fixedNow = () => new Date("2026-12-09T12:00:00.000Z");
  const buf = mk(
    Array.from({ length: 80 }, () => [rnd(0, 1), rnd(0.85, 1), rnd(0, 1), rnd(0, 0.1)])
  );

  const srcReport = evaluateStability(buf, { now: fixedNow });
  const distReport = distMod.evaluateStability(buf, { now: fixedNow });
  assert.deepStrictEqual(distReport, srcReport);
});
