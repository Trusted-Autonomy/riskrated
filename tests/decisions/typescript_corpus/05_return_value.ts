// expect: both::1 ## return ## A and B ## a ;; b ## ok
// expect: either::1 ## return ## A or B ## a ;; b ## ok
export function both(a: boolean, b: boolean): boolean {
  return a && b;
}
export const either = (a: boolean, b: boolean): boolean => a || b;
