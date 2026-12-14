// expect: classify::1 ## match-guard ## A and B ## x > 10 ;; strict ## ok
// expect: classify::2 ## match-guard ## A or B ## x < 0 ;; x == 7 ## ok
pub fn classify(n: i32, strict: bool) -> &'static str {
    match n {
        x if x > 10 && strict => "big",
        0 => "zero",
        x if x < 0 || x == 7 => "odd",
        _ => "other",
    }
}
