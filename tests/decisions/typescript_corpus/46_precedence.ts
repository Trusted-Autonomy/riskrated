// expect: prec::1 ## return ## A or (B and C) ## a ;; b ;; c ## ok
export function prec(a: boolean, b: boolean, c: boolean): boolean {
  return a || (b && c);
}
