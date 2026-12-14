// expect: pick::1 ## ternary ## A and B ## a ;; b ## ok
pub fn pick(a: bool, b: bool, c: i32) -> i32 {
    let v = if a && b { c } else { -c };
    v
}
