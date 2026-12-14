// expect: lbl::1 ## return ## A or B or C ## a ;; b ;; "d" ## ok ## notes: value
export function lbl(a?: string, b?: string): string {
  return a || b || "d";
}
