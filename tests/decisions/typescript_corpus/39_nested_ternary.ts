// expect: nest::1 ## ternary ## A and B ## b ;; c ## ok
export function nest(a: boolean, b: boolean, c: boolean): number {
  return a ? (b && c ? 1 : 2) : 3;
}
