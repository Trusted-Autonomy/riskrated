// expect: find::1 ## if ## A and B ## v[i] > lo ;; v[i] < hi ## ok
pub fn find(v: &[i32], lo: i32, hi: i32) -> Option<usize> {
    let mut i = 0;
    loop {
        if i >= v.len() {
            break;
        }
        if v[i] > lo && v[i] < hi {
            return Some(i);
        }
        i += 1;
    }
    None
}
