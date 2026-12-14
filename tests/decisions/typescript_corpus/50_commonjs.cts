// expect: c::1 ## return ## A or B ## a ;; b ## ok
export function c(a: boolean, b: boolean): boolean {
  return a || b;
}
