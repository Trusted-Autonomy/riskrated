// expect: g::1 ## return ## A and B ## v !== undefined ;; w !== undefined ## ok
type Both = { a: 1 } & { b: 2 };
type Either = "x" | "y";
export function g<T extends Both | Either>(v: T | undefined, w: T): boolean {
  return v !== undefined && w !== undefined;
}
