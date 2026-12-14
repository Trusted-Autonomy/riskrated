// expect: mk::closure1 ## return ## A or B ## a ;; b ## ok
pub fn mk(a: bool, b: bool) -> impl Fn() -> bool {
    move || a || b
}
