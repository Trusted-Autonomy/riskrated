// expect: escape::1 ## assign ## A and B ## a > 0 ;; b > 0 ## unanalyzable: escapes
fun escape(a: Int, b: Int): Int {
    val ok = a > 0 && b > 0
    println(ok)
    return a
}
