// expect: tryit::1 ## argument ## A and B ## a? ;; b? ## ok
pub fn tryit(a: Option<bool>, b: Option<bool>) -> Option<bool> {
    Some(a? && b?)
}
