// expect: assign::1 ## assign ## A ## o.a ## ok ## notes: nullish, assign-op, folded
// expect: assign::2 ## assign ## A and B ## o.f ;; o.n !== undefined ## ok ## notes: value, assign-op
// expect: assign::3 ## assign ## A ## o.n ## ok ## notes: value, assign-op, folded
export function assign(o: { a?: string; n?: number; f: boolean }): void {
  o.a ??= "x";
  o.f &&= o.n !== undefined;
  o.n ||= 3;
}
