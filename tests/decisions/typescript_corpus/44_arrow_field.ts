// expect: Btn.onClick::1 ## return ## A and B ## a ;; b ## ok
export class Btn {
  onClick = (a: boolean, b: boolean): boolean => a && b;
}
