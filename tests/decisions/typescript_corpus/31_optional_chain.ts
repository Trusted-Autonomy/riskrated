// expect: opt::1 ## return ## A or B ## o?.a?.b ?? false ;; k ## ok
// expect: opt::2 ## other ## A ## o?.a?.b ## ok ## notes: nullish, folded
export function opt(o?: { a?: { b?: boolean } }, k = false): boolean {
  return (o?.a?.b ?? false) || k;
}
