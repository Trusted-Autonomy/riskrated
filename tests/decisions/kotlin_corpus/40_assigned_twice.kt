// expect: twice::1 ## assign ## A and B ## a ;; b ## unanalyzable: `ok` is bound 2 times
// expect: twice::2 ## assign ## A or B ## ok ;; a ## unanalyzable: assigned by `=`
fun twice(a: Boolean, b: Boolean): Int {
    var ok = a && b
    ok = ok || a
    if (ok) {
        return 1
    }
    return 0
}
