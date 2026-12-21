// expect: defaults::1 ## assign ## A ## a ## ok ## notes: value, folded
// expect: defaults::2 ## assign ## A ## b ## ok ## notes: value, folded
export function defaults(a: string[] | undefined, b: string): string {
  const list = a || [];
  const s = b || "none";
  return s + list.length;
}
