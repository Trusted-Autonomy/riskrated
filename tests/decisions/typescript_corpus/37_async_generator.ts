// expect: gen::1 ## if ## A or B ## a ;; b ## ok
export async function* gen(a: boolean, b: boolean): AsyncGenerator<number> {
  if (a || b) {
    yield 1;
  }
}
