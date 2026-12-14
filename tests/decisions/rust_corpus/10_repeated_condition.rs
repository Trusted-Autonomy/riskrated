// expect: rep::1 ## if ## (A and B) or (not A and C) ## a ;; b ;; c ## ok
pub fn rep(a: bool, b: bool, c: bool) -> u8 {
    let mut r = 0;
    if (a && b) || (!a && c) {
        r = 1;
    }
    r
}
