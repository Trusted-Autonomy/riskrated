// expect: letTwice::1 ## assign ## A and B ## a ;; b ## unanalyzable: bound 2 times
export function letTwice(a: boolean, b: boolean): number {
  let ok = a && b;
  ok = !ok;
  if (ok) {
    return 1;
  }
  return 0;
}
