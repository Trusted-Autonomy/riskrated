// expect: leaf::1 ## if ## (A and B) or C ## a ;; b ;; c ## ok
export function leaf(a: boolean, b: boolean, c: boolean): number {
  const ok = a && b;
  if (ok || c) {
    return 1;
  }
  return 0;
}
