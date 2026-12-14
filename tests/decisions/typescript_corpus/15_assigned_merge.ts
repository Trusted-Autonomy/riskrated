// expect: merge::1 ## if ## A and B ## a ;; b ## ok
export function merge(a: boolean, b: boolean): number {
  const ok = a && b;
  if (ok) {
    return 1;
  }
  return 0;
}
