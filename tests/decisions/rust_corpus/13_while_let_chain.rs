// expect: count::1 ## while ## A and B ## let Some(v) = it.next() ;; v < max ## ok ## notes: let
pub fn count(it: &mut std::vec::IntoIter<i32>, max: i32) -> i32 {
    let mut n = 0;
    while let Some(v) = it.next() && v < max {
        n += v;
    }
    n
}
