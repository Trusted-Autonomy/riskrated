// expect: texts::1 ## if ## A and B ## a ;; b ## ok
// a && b in a line comment is not code
pub fn texts(a: bool, b: bool) -> &'static str {
    /* x || y in a block comment */
    let s = "a && b || c";
    let c = '&';
    let _ = c;
    if a /* && fake */ && b {  // trailing || comment
        return s;
    }
    "none"
}
