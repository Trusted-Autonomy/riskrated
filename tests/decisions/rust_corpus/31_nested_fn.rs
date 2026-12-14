// expect: outer::inner::1 ## return ## A or B ## x ;; y ## ok
// expect: outer::1 ## if ## A and B ## a ;; b ## ok
pub fn outer(a: bool, b: bool) -> bool {
    fn inner(x: bool, y: bool) -> bool {
        x || y
    }
    if a && b {
        return inner(a, b);
    }
    false
}
