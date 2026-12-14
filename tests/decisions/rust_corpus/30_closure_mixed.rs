// expect: mixed::1 ## if ## A and B ## a ;; b ## ok
// expect: mixed::closure1 ## assign ## A or B ## x > 0 ;; a ## unanalyzable: inside a closure
// expect: mixed::closure2 ## return ## A and B ## *x != 0 ;; b ## ok
pub fn mixed(v: Vec<i32>, a: bool, b: bool) -> Vec<i32> {
    if a && b {
        return Vec::new();
    }
    v.into_iter()
        .map(|x| {
            let keep = x > 0 || a;
            if keep { x } else { -x }
        })
        .filter(|x| *x != 0 && b)
        .collect()
}
