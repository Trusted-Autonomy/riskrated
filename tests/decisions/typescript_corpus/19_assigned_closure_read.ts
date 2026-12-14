// expect: viaClosure::1 ## assign ## A and B ## a ;; b ## unanalyzable: nested function
export function viaClosure(a: boolean, b: boolean): () => number {
  const ok = a && b;
  return () => (ok ? 1 : 0);
}
