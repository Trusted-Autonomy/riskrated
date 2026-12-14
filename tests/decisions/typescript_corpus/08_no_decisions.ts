// expect: (none)
export function plain(a: boolean, p?: { q?: number }): number {
  const n = a ? 1 : 2;
  const b = !a;
  const m = p?.q;
  return b ? n + (m === undefined ? 0 : m) : 0;
}
