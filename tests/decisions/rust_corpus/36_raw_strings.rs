// expect: raws::1 ## if ## A or B ## a ;; b ## ok
pub fn raws(a: bool, b: bool) -> &'static str {
    let r = r#"if a && b || c { "quoted" }"#;
    let t = r"x && y";
    let _ = t;
    if a || b {
        return r;
    }
    "z"
}
