// expect: outer::inner::f::1 ## return ## A and B ## a ;; b ## ok
// expect: outer::g::1 ## return ## A or B ## a ;; b ## ok
pub mod outer {
    pub mod inner {
        pub fn f(a: bool, b: bool) -> bool {
            a && b
        }
    }

    pub fn g(a: bool, b: bool) -> bool {
        a || b
    }
}
