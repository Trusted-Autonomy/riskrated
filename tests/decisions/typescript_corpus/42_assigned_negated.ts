// expect: negated::1 ## if ## not (A and B) ## a ;; b ## ok
export function negated(a: boolean, b: boolean): number {
  const ok = a && b;
  if (!ok) {
    return 1;
  }
  return 0;
}
