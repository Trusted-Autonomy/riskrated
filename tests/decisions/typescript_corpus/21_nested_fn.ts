// expect: outer.inner::1 ## return ## A or B ## c ;; d ## ok
// expect: outer::1 ## return ## A and B ## inner(a, b) ;; a ## ok
export function outer(a: boolean, b: boolean): boolean {
  function inner(c: boolean, d: boolean): boolean {
    return c || d;
  }
  return inner(a, b) && a;
}
