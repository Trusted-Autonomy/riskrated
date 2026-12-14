// expect: nots::1 ## if ## not (A and B) ## a ;; b ## ok
export function nots(a: boolean, b: boolean): boolean {
  if (!(a && b)) {
    return false;
  }
  const lone = !a;
  return lone;
}
