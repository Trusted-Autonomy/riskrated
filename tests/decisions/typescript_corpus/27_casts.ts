// expect: casts::1 ## return ## A and B ## a ;; b!.length > 0 ## ok
// expect: nn::1 ## return ## A and B ## a ;; b ## ok
export function casts(a: unknown, b?: string): boolean {
  return (a as boolean) && (b!.length > 0);
}
export function nn(a?: boolean, b?: boolean): boolean {
  return a! && b!;
}
