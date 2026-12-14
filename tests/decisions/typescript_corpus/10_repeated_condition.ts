// expect: rep::1 ## return ## (A and B) or (A and C) ## a ;; b ;; c ## ok
export function rep(a: boolean, b: boolean, c: boolean): boolean {
  return (a && b) || (a && c);
}
