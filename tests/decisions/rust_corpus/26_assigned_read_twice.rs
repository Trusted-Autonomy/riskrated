// expect: leaks::1 ## assign ## A and B ## a ;; b ## unanalyzable: is read 2 times
pub fn leaks(a: bool, b: bool) -> bool {
    let ok = a && b;
    take(ok);
    ok == a
}

fn take(_x: bool) {}
