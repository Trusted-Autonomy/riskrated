// expect: run::closure1 ## return ## A and B ## x > lo ;; x < hi ## ok
export function run(xs: number[], lo: number, hi: number): number[] {
  return xs.filter((x) => x > lo && x < hi);
}
