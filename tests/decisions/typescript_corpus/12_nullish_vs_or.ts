// expect: mix::1 ## other ## A or B ## a ?? b ;; c ## ok
// expect: mix::2 ## other ## A or B ## a ;; b ## ok ## notes: nullish
export function mix(a: number | null, b: number | null, c: number): boolean {
  return ((a ?? b) || c) > 0;
}
