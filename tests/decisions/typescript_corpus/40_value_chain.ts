// expect: lbl::1 ## return ## A or B ## a ;; b ## ok ## notes: value, folded
export function lbl(a?: string, b?: string): string {
  return a || b || "d";
}
