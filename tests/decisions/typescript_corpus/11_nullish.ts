// expect: pickName::1 ## assign ## A or B ## name ;; fallback ## ok ## notes: nullish
export function pickName(name: string | undefined, fallback: string): string {
  const n = name ?? fallback;
  return n;
}
