// expect: range::1 ## return ## A and B ## lo <= x ;; x < hi ## ok
pub fn range(lo: i32, x: i32, hi: i32) -> bool {
    lo <= x && x < hi
}
