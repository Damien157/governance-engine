// The compiled JavaScript must behave exactly like the TypeScript source.
import { test } from "node:test";
import assert from "node:assert/strict";
import * as src from "../src/index.ts";
// @ts-ignore: built by `npm run build`
import * as dist from "../dist/index.js";
import { makeRng } from "./helpers.ts";

test("dist and src give identical reports on 1000 random buffers", () => {
  const rnd = makeRng(5);
  const now = () => new Date(0);
  for (let i = 0; i < 1000; i++) {
    const buf = new Float64Array(4 * Math.floor(rnd(0, 50)));
    for (let j = 0; j < buf.length; j++) buf[j] = rnd(0, 1) < 0.03 ? NaN : rnd(-0.05, 1.05);
    assert.deepEqual(dist.evaluateStability(buf, { now }), src.evaluateStability(buf, { now }), `run ${i}`);
  }
  assert.equal(dist.EVALUATOR_VERSION, src.EVALUATOR_VERSION);
});
