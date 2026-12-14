// expect: eqs::1 ## argument ## A and B ## a ;; b ## ok
// expect: eqs::2 ## ternary ## A or B ## a ;; b ## ok
// expect: eqs::3 ## argument ## A or B ## n > 1 ;; a ## ok
pub fn eqs(a: bool, b: bool, n: i32) {
    assert_eq!(n, 3);
    assert_eq!(a && b, true);
    assert_ne!(n, if a || b { 1 } else { 2 });
    debug_assert_eq!(a, b, "{}", n > 1 || a);
}
