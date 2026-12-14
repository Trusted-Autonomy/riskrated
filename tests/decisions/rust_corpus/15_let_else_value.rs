// expect: must::1 ## let-else ## A and B ## a ;; b ## ok
pub fn must(a: bool, b: bool) -> i32 {
    let true = (a && b) else {
        return 0;
    };
    1
}
