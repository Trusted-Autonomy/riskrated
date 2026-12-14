// expect: both::1 ## return ## A and B ## a ;; b ## ok
// expect: either::1 ## return ## A or B ## a ;; b ## ok
// expect: store::1 ## assign ## A and not B ## a ;; b ## unanalyzable: assigned by
pub fn both(a: bool, b: bool) -> bool {
    a && b
}

pub fn either(a: bool, b: bool) -> bool {
    return a || b;
}

pub fn store(a: bool, b: bool, out: &mut bool) {
    *out = a && !b;
}
