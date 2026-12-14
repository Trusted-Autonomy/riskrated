// expect: limits::within::1 ## return ## A and (B or C) ## n < MAX ;; strict ;; n > 0 ## ok
// expect: <module>::1 ## assign ## A and B ## MAX > 3 ;; MAX < 20 ## unanalyzable: assigned to a const or static
pub mod limits {
    pub const MAX: u32 = 10;

    pub fn within(n: u32, strict: bool) -> bool {
        n < MAX && (strict || n > 0)
    }

    pub struct S;

    impl S {
        pub const OK: bool = MAX > 3 && MAX < 20;
    }
}
