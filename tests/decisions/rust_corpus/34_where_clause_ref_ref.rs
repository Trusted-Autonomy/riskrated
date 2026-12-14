// expect: apply::1 ## return ## A and B ## f(&x) ;; strict ## ok
pub fn apply<F>(f: F, x: &u8, strict: bool) -> bool
where
    F: Fn(&&u8) -> bool,
{
    f(&x) && strict
}
