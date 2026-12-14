// expect: destr::1 ## other ## A and B ## a ;; b ## ok
export function destr(a: boolean, b: boolean): number {
  const { v } = { v: a && b };
  return v ? 1 : 0;
}
