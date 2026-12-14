// expect: filt::closure1 ## return ## A and B ## **x > lo ;; **x < hi ## ok
// expect: filt::closure2 ## return ## A or B ## *x == lo ;; *x == hi ## ok
pub fn filt(v: &[i32], lo: i32, hi: i32) -> usize {
    let n = v.iter().filter(|x| **x > lo && **x < hi).count();
    let any = v.iter().any(|x| *x == lo || *x == hi);
    n + any as usize
}
