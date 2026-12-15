// expect: rebind::1 ## assign ## A and B ## x > 0 ;; b > 0 ## unanalyzable: `x` is re-bound
fun rebind(a: Int, b: Int): Int {
    var x = a
    val ok = x > 0 && b > 0
    x = 5
    if (ok) {
        return x
    }
    return 0
}
