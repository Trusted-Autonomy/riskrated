// expect: gate::1 ## if ## (A and B and C) or D ## a ;; b ;; c ;; d ## ok
pub fn gate(a: bool, b: bool, c: bool, d: bool) -> bool {
    if a && (b && c) || d {
        return true;
    }
    false
}
