// expect: rebound::1 ## assign ## A and B ## a ;; b ## unanalyzable: is re-bound between
pub fn rebound(a: bool, b: bool) -> u8 {
    let mut a = a;
    let ok = a && b;
    a = false;
    let _ = a;
    if ok {
        return 1;
    }
    0
}
