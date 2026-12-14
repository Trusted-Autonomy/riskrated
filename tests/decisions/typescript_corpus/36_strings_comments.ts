// expect: sc::1 ## ternary ## A and B ## a ;; b ## ok
export function sc(a: boolean, b: boolean): string {
  // a && b in a comment
  const s = "a && b";
  const t = `x && ${a} || y`;
  return /* c */ a /* d */ && /* e */ b ? s : t;
}
