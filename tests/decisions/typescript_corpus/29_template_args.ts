// expect: tpl::1 ## argument ## A and B ## a ;; b ## ok
// expect: tpl::2 ## template ## A or B ## a ;; b ## ok
export function tpl(a: boolean, b: boolean): string {
  console.log(a && b);
  return `v=${a || b}`;
}
