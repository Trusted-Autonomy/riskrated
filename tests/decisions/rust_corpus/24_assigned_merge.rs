// expect: merged::1 ## if ## (A and B) or C ## a ;; b ;; c ## ok
pub fn merged(a: bool, b: bool, c: bool) -> u8 {
    let ok = a && b || c;
    if ok {
        return 1;
    }
    0
}
