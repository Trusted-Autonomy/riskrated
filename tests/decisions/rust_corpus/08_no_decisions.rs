// expect: (none)
// A single negation, comparisons and plain branches are not decisions.
pub fn plain(flag: bool, n: i32) -> i32 {
    if !flag {
        return 1;
    }
    if n > 0 {
        return 2;
    }
    3
}
