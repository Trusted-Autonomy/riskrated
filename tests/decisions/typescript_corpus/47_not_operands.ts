// expect: nn2::1 ## if ## not A and not B ## a ;; b ## ok
export function nn2(a: boolean, b: boolean): boolean {
  if (!a && !b) {
    return false;
  }
  return true;
}
