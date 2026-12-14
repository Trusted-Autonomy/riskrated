// expect: Policy::both::1 ## return ## A and B ## a ;; b ## ok
// expect: Strict::Policy::allows::1 ## return ## A or B ## a ;; b ## ok
pub trait Policy {
    fn allows(&self, a: bool, b: bool) -> bool;
    fn both(&self, a: bool, b: bool) -> bool {
        a && b
    }
}

pub struct Strict;

impl Policy for Strict {
    fn allows(&self, a: bool, b: bool) -> bool {
        a || b
    }
}

pub struct Loose<T>(T);

impl<T: Copy> Policy for Loose<T> {
    fn allows(&self, a: bool, _b: bool) -> bool {
        a
    }
}
