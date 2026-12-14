// expect: first_big::1 ## if ## A and B ## let Some(x) = v.first() ;; *x > limit ## ok ## notes: let
pub fn first_big(v: &[i32], limit: i32) -> bool {
    if let Some(x) = v.first() && *x > limit {
        return true;
    }
    false
}
