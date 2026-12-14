// expect: fire::1 ## expression-statement ## A and B ## a ;; cb() ## ok
export function fire(a: boolean, cb: () => void): void {
  a && cb();
}
