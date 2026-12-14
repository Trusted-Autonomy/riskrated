// expect: checks::1 ## assert ## A and B ## a ;; b ## ok
// expect: checks::2 ## assert ## A or B ## n > 0 ;; a ## ok
// expect: checks::3 ## argument ## A and B ## a ;; b ## ok
pub fn checks(a: bool, b: bool, n: i32) {
    assert!(a && b);
    debug_assert!(n > 0 || a, "n was {}", n);
    assert!(n != 3, "needs both {}", a && b);
}
