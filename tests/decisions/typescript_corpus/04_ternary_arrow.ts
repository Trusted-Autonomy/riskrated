// expect: pick::1 ## ternary ## A and B ## a ;; b ## ok
export const pick = (a: boolean, b: boolean): string => (a && b ? "x" : "y");
