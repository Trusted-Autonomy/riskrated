// expect: captured::1 ## assign ## A and B ## a ;; b ## unanalyzable: nested function or closure
pub fn captured(a: bool, b: bool) -> bool {
    let ok = a && b;
    let f = || ok;
    f()
}
