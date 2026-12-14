// Property-based fuzz: thousands of random buffers, the guarantees must always hold.
import { test } from "node:test";
import assert from "node:assert/strict";
import { evaluateStability as ev, SOVEREIGN_BOUND } from "../src/index.ts";
import { makeRng } from "./helpers.ts";

const RUNS = Number(process.env.SOVEREIGN_FUZZ_RUNS ?? 4000);

// Values chosen to hit edges: domain bounds, just outside, non-finite, tiny/huge.
const SPECIAL = [0, 1, 0.5, -0, 1e-15, 1 - 1e-15, -1e-15, 1 + 1e-15, 2, -1, 1e300, -1e300,
  NaN, Infinity, -Infinity, Number.MIN_VALUE, Number.MAX_VALUE];

function randomBuffer(rnd: (a: number, b: number) => number): { buf: Float64Array; stride: number } {
  const stride = rnd(0, 1) < 0.85 ? 4 : 4 + Math.floor(rnd(1, 4));
  const n = Math.floor(rnd(0, 60));
  const misalign = rnd(0, 1) < 0.05 ? Math.floor(rnd(1, stride)) : 0;
  const style = rnd(0, 1);
  const buf = new Float64Array(n * stride + misalign);
  for (let i = 0; i < buf.length; i++) {
    const p = rnd(0, 1);
    if (style < 0.5) buf[i] = p < 0.02 ? SPECIAL[Math.floor(rnd(0, SPECIAL.length))] : rnd(0, 1);
    else if (style < 0.7) buf[i] = SPECIAL[Math.floor(rnd(0, SPECIAL.length))];
    else if (style < 0.85) buf[i] = Math.round(rnd(0, 1) * 4) / 4;   // many repeats -> constant columns
    else buf[i] = rnd(-0.1, 1.1);
  }
  return { buf, stride };
}

test(`${RUNS} random buffers: never throws, always finite, verdict consistent with reasons`, () => {
  const rnd = makeRng(2026);
  const seen = { STABLE: 0, UNSTABLE: 0, INVALID_INPUT: 0 } as Record<string, number>;
  for (let run = 0; run < RUNS; run++) {
    const { buf, stride } = randomBuffer(rnd);
    const r = ev(buf, { stride, now: () => new Date(0) });
    seen[r.verdict]++;
    const ctx = `run ${run}`;

    for (const v of [r.baseV, r.weightedV, r.entropy, r.severity, r.maxW, r.structuralDet,
      r.corrDet, r.energyBufferPercent, ...Object.values(r.tensor)]) {
      assert.ok(Number.isFinite(v), ctx);
    }
    assert.ok(r.entropy >= 0 && r.entropy <= 1, ctx);
    assert.ok(r.corrDet >= 0 && r.corrDet <= 1, ctx);
    assert.ok(r.maxW >= 0 && r.maxW <= 11, ctx);

    // STABLE exactly when there are no reasons, and only with judged, OK structure,
    // energy below the ceiling and a real stress signal.
    assert.equal(r.verdict === "STABLE", r.reasons.length === 0, ctx);
    if (r.verdict === "STABLE") {
      assert.equal(r.structureStatus, "OK", ctx);
      assert.ok(r.weightedV < SOVEREIGN_BOUND, ctx);
      assert.notEqual(r.phase, "NO_SIGNAL", ctx);
      assert.notEqual(r.phase, "SUPERCRITICAL", ctx);
      assert.equal(r.invalidRecords, 0, ctx);
      assert.notDeepEqual(r.constantColumns, ["H", "I", "Q"], ctx);
    }
    if (r.verdict === "INVALID_INPUT") {
      assert.equal(r.phase, "INVALID", ctx);
      assert.equal(r.reasons.length, 1, ctx);
    }
    // Any invalid record poisons the whole report.
    if (r.invalidRecords > 0) assert.equal(r.verdict, "INVALID_INPUT", ctx);
  }
  // The generator must actually reach every outcome, or the property is hollow.
  for (const k of Object.keys(seen)) assert.ok(seen[k] > 20, `${k} seen ${seen[k]} times`);
});

test("record order does not change the verdict (single-pass shift is order-safe)", () => {
  const rnd = makeRng(77);
  for (let run = 0; run < 300; run++) {
    const n = 2 + Math.floor(rnd(0, 50));
    const recs = Array.from({ length: n }, () => [rnd(0, 1), rnd(0.5, 1), rnd(0, 1), rnd(0, 0.3)]);
    const shuffled = [...recs].sort(() => rnd(0, 1) - 0.5);
    const a = ev(new Float64Array(recs.flat()));
    const b = ev(new Float64Array(shuffled.flat()));
    assert.equal(a.verdict, b.verdict, `run ${run}`);
    assert.deepEqual(a.reasons, b.reasons, `run ${run}`);
    assert.ok(Math.abs(a.weightedV - b.weightedV) <= 1e-6 * Math.max(1, a.weightedV), `run ${run}`);
    assert.ok(Math.abs(a.corrDet - b.corrDet) < 1e-9, `run ${run}`);
  }
});

test("covariance matches a straightforward two-pass computation", () => {
  const rnd = makeRng(88);
  for (let run = 0; run < 200; run++) {
    const n = 2 + Math.floor(rnd(0, 80));
    const recs = Array.from({ length: n }, () => [rnd(0, 1), rnd(0, 1), rnd(0, 1), rnd(0, 0.2)]);
    const r = ev(new Float64Array(recs.flat()), { allowStableWithoutStructure: true });
    const mean = (k: number) => recs.reduce((s, x) => s + x[k], 0) / n;
    const cov = (a: number, b: number) => {
      const ma = mean(a), mb = mean(b);
      return recs.reduce((s, x) => s + (x[a] - ma) * (x[b] - mb), 0) / n;
    };
    const close = (x: number, y: number) => Math.abs(x - y) < 1e-12;
    assert.ok(close(r.tensor.covHH, cov(0, 0)), `run ${run} covHH`);
    assert.ok(close(r.tensor.covHI, cov(0, 1)), `run ${run} covHI`);
    assert.ok(close(r.tensor.covIQ, cov(1, 2)), `run ${run} covIQ`);
    assert.ok(close(r.tensor.covQQ, cov(2, 2)), `run ${run} covQQ`);
  }
});

test("large offsets do not destroy precision (shifted accumulation)", () => {
  // Values clustered near 1 with tiny spread: naive sum-of-squares loses this.
  const rnd = makeRng(99);
  const recs = Array.from({ length: 10_000 }, () => [1 - rnd(0, 1e-6), 1 - rnd(0, 1e-6), 1 - rnd(0, 1e-6), 0.01]);
  const r = ev(new Float64Array(recs.flat()));
  const expected = 1e-12 / 12; // variance of U(0, 1e-6)
  assert.ok(Math.abs(r.tensor.covHH - expected) / expected < 0.05, `covHH ${r.tensor.covHH}`);
});
