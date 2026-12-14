export function makeRng(initialSeed = 42) {
  let seed = initialSeed >>> 0;
  return (min: number, max: number): number => {
    seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0;
    return min + (seed / 0x1_0000_0000) * (max - min);
  };
}
export const mk = (recs: number[][]): Float64Array => new Float64Array(recs.flat());
export const makeHealthy = (rnd: (a: number, b: number) => number) => () => [
  rnd(0, 1), rnd(0.9, 1), rnd(0, 1), rnd(0, 0.05),
];
export const fleet = (n: number, factory: () => number[]): number[][] =>
  Array.from({ length: n }, factory);
