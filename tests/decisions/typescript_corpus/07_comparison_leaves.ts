// expect: leaves::1 ## if ## A and B ## typeof x === "string" ;; x.length > 0 ## ok
// expect: leaves::2 ## return ## A or B ## x instanceof Date ;; "k" in o ## ok
export function leaves(x: unknown, o: object): boolean {
  if (typeof x === "string" && x.length > 0) {
    return true;
  }
  return x instanceof Date || "k" in o;
}
