// expect: sign::1 ## ternary ## A and B ## n > 0 ;; strict ## ok
// expect: sign::2 ## ternary ## A or not B ## n < 0 ;; strict ## ok
pub fn sign(n: i32, strict: bool) -> i32 {
    if n > 0 && strict {
        1
    } else if n < 0 || !strict {
        -1
    } else {
        0
    }
}
