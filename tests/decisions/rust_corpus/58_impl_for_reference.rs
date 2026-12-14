// expect: &u8::Ok2::ok::1 ## return ## A and B ## a ;; **self > 1 ## ok
pub trait Ok2 {
    fn ok(&self, a: bool) -> bool;
}

impl Ok2 for &u8 {
    fn ok(&self, a: bool) -> bool {
        a && **self > 1
    }
}
