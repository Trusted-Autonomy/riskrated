// expect: Wrapper::From::from::1 ## argument ## A and B ## p.0 ;; p.1 ## ok
// expect: Wrapper::From::from::2 ## argument ## A or A ## b ## ok
pub struct Wrapper(pub bool);

impl From<(bool, bool)> for Wrapper {
    fn from(p: (bool, bool)) -> Self {
        Wrapper(p.0 && p.1)
    }
}

impl From<bool> for Wrapper {
    fn from(b: bool) -> Self {
        Wrapper(b || b)
    }
}
