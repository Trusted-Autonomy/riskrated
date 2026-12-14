// expect: m::1 ## match-guard ## A and B ## v > 3 ;; strict ## ok
// expect: m2::1 ## return ## (A and B) or C ## matches!(o, Some(1) | None) ;; a ;; b ## ok
pub fn m(o: Option<i32>, strict: bool) -> bool {
    matches!(o, Some(v) if v > 3 && strict)
}

pub fn m2(o: Option<i32>, a: bool, b: bool) -> bool {
    matches!(o, Some(1) | None) && a || b
}
