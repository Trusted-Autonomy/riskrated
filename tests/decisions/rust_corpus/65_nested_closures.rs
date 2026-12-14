// expect: nest::closure1 ## return ## A or B ## row.iter().any(|x| *x > lo && *x < hi) ;; row.is_empty() ## ok
// expect: nest::closure2 ## return ## A and B ## *x > lo ;; *x < hi ## ok
// expect: <module>::closure1 ## return ## A and B ## x > 0 ;; x < 10 ## ok
pub fn nest(v: Vec<Vec<i32>>, lo: i32, hi: i32) -> usize {
    v.iter()
        .filter(|row| row.iter().any(|x| *x > lo && *x < hi) || row.is_empty())
        .count()
}

pub const CHECK: fn(i32) -> bool = |x| x > 0 && x < 10;
