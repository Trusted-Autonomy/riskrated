// expect: pair::1 ## if ## A and B and C and D ## let Some(x) = a ;; let Some(y) = b ;; x + y > lim ;; x != y ## ok ## notes: let
pub fn pair(a: Option<i32>, b: Option<i32>, lim: i32) -> bool {
    if let Some(x) = a && let Some(y) = b && x + y > lim && x != y {
        return true;
    }
    false
}
