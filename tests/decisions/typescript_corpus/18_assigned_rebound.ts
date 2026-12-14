// expect: rebound::1 ## assign ## A and B ## a ;; b ## unanalyzable: re-bound
export function rebound(a: boolean, b: boolean): number {
  const ok = a && b;
  a = !a;
  if (ok) {
    return 1;
  }
  return 0;
}
