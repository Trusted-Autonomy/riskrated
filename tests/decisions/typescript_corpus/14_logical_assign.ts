// expect: assign::1 ## assign ## A or B ## o.a ;; "x" ## ok ## notes: nullish, assign-op
// expect: assign::2 ## assign ## A and B ## o.f ;; o.n !== undefined ## ok ## notes: value, assign-op
// expect: assign::3 ## assign ## A or B ## o.n ;; 3 ## ok ## notes: value, assign-op
export function assign(o: { a?: string; n?: number; f: boolean }): void {
  o.a ??= "x";
  o.f &&= o.n !== undefined;
  o.n ||= 3;
}
