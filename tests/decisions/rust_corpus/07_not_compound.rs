// expect: rejected::1 ## return ## not (A and B) ## a ;; b ## ok
pub fn rejected(a: bool, b: bool) -> bool {
    !(a && b)
}
