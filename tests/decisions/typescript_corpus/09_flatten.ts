// expect: flat::1 ## if ## A and B and C ## a ;; b ;; c ## ok
// expect: flat::2 ## if ## A or B or C ## a ;; b ;; c ## ok
// expect: flat::3 ## if ## (A and B) or C ## a ;; b ;; c ## ok
export function flat(a: boolean, b: boolean, c: boolean): number {
  if (a && b && c) {
    return 1;
  }
  if (a || (b || c)) {
    return 2;
  }
  if ((a && b) || c) {
    return 3;
  }
  return 0;
}
