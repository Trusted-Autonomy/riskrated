// expect: Util.both::1 ## return ## A and B ## a ;; b ## ok
export namespace Util {
  export function both(a: boolean, b: boolean): boolean {
    return a && b;
  }
}
