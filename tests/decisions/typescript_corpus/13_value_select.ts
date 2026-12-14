// expect: defaults::1 ## assign ## A or B ## a ;; [] ## ok ## notes: value
// expect: defaults::2 ## assign ## A or B ## b ;; "none" ## ok ## notes: value
export function defaults(a: string[] | undefined, b: string): string {
  const list = a || [];
  const s = b || "none";
  return s + list.length;
}
