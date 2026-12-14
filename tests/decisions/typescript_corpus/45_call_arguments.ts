// expect: calls::1 ## argument ## A and B ## a ;; b ## ok
// expect: calls::2 ## argument ## A or B ## c ;; d ## ok
declare function f(x: boolean, y: boolean): void;
export function calls(a: boolean, b: boolean, c: boolean, d: boolean): void {
  f(a && b, c || d);
}
