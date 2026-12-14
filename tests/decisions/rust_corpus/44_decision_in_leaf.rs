// expect: deep::1 ## if ## A and B ## a ;; xs.iter().any(|x| *x || b) ## ok
// expect: deep::closure1 ## return ## A or B ## *x ;; b ## ok
// expect: deep::2 ## return ## A or B ## c ;; a ## ok
pub fn deep(a: bool, b: bool, c: bool, xs: &[bool]) -> bool {
    if a && xs.iter().any(|x| *x || b) {
        return c || a;
    }
    false
}
