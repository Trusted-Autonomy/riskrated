// expect: shadow::1 ## assign ## A and B ## a ;; b ## unanalyzable: is bound 2 times
pub fn shadow(a: bool, b: bool) -> u8 {
    let ok = a && b;
    let ok = !ok;
    if ok { 1 } else { 0 }
}
