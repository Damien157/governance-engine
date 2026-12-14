// The compiled JavaScript must behave exactly like the TypeScript source.
// Run by `npm run test:dist` (which builds first). Kept out of test/*.test.ts so a plain
// `npm test` works on a fresh clone, where dist/ does not exist (the repo ignores dist/).
import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import * as src from "../../src/index.ts";
// @ts-ignore: built by `npm run build`
import * as dist from "../../dist/index.js";
import { makeRng } from "../helpers.ts";

const root = path.resolve(import.meta.dirname, "../..");
const now = () => new Date(0);

type Case = { name: string; buf: Float64Array; opts: Record<string, unknown> };

function cases(): Case[] {
  const rnd = makeRng(5);
  const out: Case[] = [];
  const fill = (n: number, stride: number, rec: () => number[]) => {
    const b = new Float64Array(n * stride);
    for (let i = 0; i < n; i++) { const r = rec(); for (let k = 0; k < stride; k++) b[i * stride + k] = r[k] ?? 0.5; }
    return b;
  };
  // Random, mostly-invalid buffers (NaN and out-of-range values).
  for (let i = 0; i < 300; i++) {
    const buf = new Float64Array(4 * Math.floor(rnd(0, 50)));
    for (let j = 0; j < buf.length; j++) buf[j] = rnd(0, 1) < 0.03 ? NaN : rnd(-0.05, 1.05);
    out.push({ name: `random ${i}`, buf, opts: {} });
  }
  // Valid fleets of every flavour, with option variety. These are the ones that exercise the maths.
  const flavours: Array<[string, () => number[]]> = [
    ["healthy", () => [rnd(0, 1), rnd(0.9, 1), rnd(0, 1), rnd(0, 0.05)]],
    ["hot", () => [rnd(0, 1), rnd(0.4, 0.6), rnd(0, 1), rnd(0.85, 0.95)]],
    ["warm", () => [rnd(0, 1), rnd(0.6, 0.9), rnd(0, 1), rnd(0.2, 0.4)]],
    ["copied H=Q", () => { const h = rnd(0, 1); return [h, rnd(0.9, 1), h, rnd(0, 0.05)]; }],
    ["constant", () => [0.5, 0.9, 0.5, 0.02]],
    ["noisy replay", () => [0.5 + rnd(0, 1e-9), 0.9 + rnd(0, 1e-9), 0.5 + rnd(0, 1e-9), 0.02]],
    // Moderately correlated columns: corrDet about 0.06, 0.03 and 0.012 (floor is 0.01), so the floor itself is exercised.
    ...[0.125, 0.0879, 0.0553].map((a): [string, () => number[]] => [`corr a=${a}`, () => {
      const h = rnd(0, 1);
      return [h, rnd(0.9, 1), Math.min(1, Math.max(0, h + rnd(-a, a))), rnd(0, 0.05)];
    }]),
    // Spread of ~3e-5 (variance ~8e-10): above the 1e-12 constant-column threshold, so real data, not a replay.
    ["tiny spread", () => [0.5 + rnd(0, 1e-4), 0.9 + rnd(0, 1e-4), 0.5 + rnd(0, 1e-4), rnd(0, 0.05)]],
    ["integrity 1", () => [rnd(0, 1), 1, rnd(0, 1), rnd(0, 0.05)]],
    ["no signal", () => [rnd(0, 1), 1, rnd(0, 1), 0]],
    ["one peak", (() => { let first = true; return () => { const p = first; first = false; return p ? [rnd(0, 1), 0.2, rnd(0, 1), 0.9] : [rnd(0, 1), rnd(0.95, 1), rnd(0, 1), rnd(0, 0.02)]; }; })()],
  ];
  const optionSets: Array<Record<string, unknown>> = [
    {}, { allowStableWithoutStructure: true }, { minStructureSamples: 5 }, { chaosLambda: 0 }, { chaosLambda: 2 }, { stride: 6 },
  ];
  for (const [name, rec] of flavours) {
    for (const n of [2, 3, 10, 29, 30, 31, 200, 400]) {
      for (const o of optionSets) {
        const stride = (o.stride as number | undefined) ?? 4;
        out.push({ name: `${name} n=${n} ${JSON.stringify(o)}`, buf: fill(n, stride, rec), opts: o });
      }
    }
  }
  // Energy exactly on a threshold: variance 1, integrity 1, 64 records, so entropy is exactly 1 and
  // weightedV is exactly 1e8 * (1 + 20 * chaosLambda): 5e8 at 0.2 (the ceiling) and 1.5e8 at 0.025 (the turbulent bound).
  for (const chaosLambda of [0.2, 0.025]) {
    out.push({ name: `on-threshold chaosLambda=${chaosLambda}`, buf: fill(64, 4, () => [rnd(0, 1), 1, rnd(0, 1), 1]), opts: { chaosLambda } });
  }
  return out;
}

test("dist and src give identical reports on every case (valid, invalid and optioned)", () => {
  for (const c of cases()) {
    assert.deepEqual(dist.evaluateStability(c.buf, { ...c.opts, now }), src.evaluateStability(c.buf, { ...c.opts, now }), c.name);
  }
});

test("the cases exercise every verdict and every reason, so the comparison cannot be vacuous", () => {
  const verdicts = new Map<string, number>();
  const seen = new Set<string>();
  for (const c of cases()) {
    const r = src.evaluateStability(c.buf, { ...c.opts, now });
    verdicts.set(r.verdict, (verdicts.get(r.verdict) ?? 0) + 1);
    for (const x of [...r.reasons, ...r.warnings]) seen.add(x);
  }
  for (const v of ["STABLE", "UNSTABLE", "INVALID_INPUT"]) assert.ok((verdicts.get(v) ?? 0) >= 50, `${v}: ${verdicts.get(v) ?? 0}`);
  for (const code of ["INVALID_RECORDS", "TOO_FEW_RECORDS", "NO_SIGNAL", "ENERGY_SUPERCRITICAL", "STRUCTURE_DEGENERATE",
    "STRUCTURE_CONSTANT", "STRUCTURE_UNJUDGED", "ENERGY_TURBULENT", "PEAK_RECORD", "CONSTANT_COLUMN"]) {
    assert.ok(seen.has(code), `no case produced ${code}`);
  }
});

test("dist reports the package version", () => {
  const pkg = JSON.parse(fs.readFileSync(path.join(root, "package.json"), "utf8"));
  assert.equal(dist.EVALUATOR_VERSION, pkg.version);
  assert.equal(dist.EVALUATOR_VERSION, src.EVALUATOR_VERSION);
});

test("dist is not older than src (stale build)", () => {
  const built = fs.statSync(path.join(root, "dist/index.js")).mtimeMs;
  const source = fs.statSync(path.join(root, "src/index.ts")).mtimeMs;
  assert.ok(built >= source, "dist/index.js is older than src/index.ts: run npm run build");
});
