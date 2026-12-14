// expect: (none)
// `if let`, `while let` and `let ... else` alone have no binary operator: not decisions.
pub fn get(o: Option<i32>) -> i32 {
    if let Some(v) = o { v } else { 0 }
}

pub fn first(o: Option<i32>) -> i32 {
    let Some(v) = o else {
        return -1;
    };
    v
}

pub fn drain(mut it: std::vec::IntoIter<i32>) -> i32 {
    let mut n = 0;
    while let Some(v) = it.next() {
        n += v;
    }
    n
}
