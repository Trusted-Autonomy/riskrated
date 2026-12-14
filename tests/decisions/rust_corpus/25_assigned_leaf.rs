// expect: nested::1 ## if ## A and not (B or C) ## c ;; a ;; b ## ok
pub fn nested(a: bool, b: bool, c: bool) -> u8 {
    let low = a || b;
    if c && !low {
        return 1;
    }
    0
}
