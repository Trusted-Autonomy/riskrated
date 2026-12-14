// expect: check::1 ## if ## A and B ## x > 0 ;; y > 0 ## ok
pub fn check(x: i32, y: i32) -> bool {
    if x > 0 && y > 0 {
        return true;
    }
    false
}
