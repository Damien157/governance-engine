// node --experimental-strip-types bench/bench.ts
import { evaluateStability } from "../src/index.ts";
import { makeRng } from "../test/helpers.ts";

for (const n of [1_000, 100_000, 1_000_000, 5_000_000]) {
  const rnd = makeRng(1);
  const buf = new Float64Array(n * 4);
  for (let i = 0; i < n; i++) {
    buf[4 * i] = rnd(0, 1); buf[4 * i + 1] = rnd(0.9, 1); buf[4 * i + 2] = rnd(0, 1); buf[4 * i + 3] = rnd(0, 0.05);
  }
  evaluateStability(buf); // warm up
  const reps = n >= 1_000_000 ? 3 : 20;
  const t = performance.now();
  let r;
  for (let k = 0; k < reps; k++) r = evaluateStability(buf);
  const ms = (performance.now() - t) / reps;
  console.log(`${n.toLocaleString().padStart(10)} records  ${ms.toFixed(2).padStart(8)} ms  ` +
    `${((n / ms) / 1000).toFixed(1)} M records/s  verdict ${r!.verdict}`);
}
