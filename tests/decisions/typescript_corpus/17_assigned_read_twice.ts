// expect: twice::1 ## assign ## A and B ## a ;; b ## unanalyzable: read 2 times
export function twice(a: boolean, b: boolean): number {
  const ok = a && b;
  if (ok) {
    return 1;
  }
  return ok ? 2 : 3;
}
