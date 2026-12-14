// expect: check::1 ## if ## A and B ## a ;; b ## ok
export function check(a: boolean, b: boolean): number {
  if (a && b) {
    return 1;
  }
  return 0;
}
