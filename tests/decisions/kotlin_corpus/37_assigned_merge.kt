// expect: merged::1 ## if ## A and B ## a > 0 ;; b > 0 ## ok
fun merged(a: Int, b: Int): Int {
    val ok = a > 0 && b > 0
    if (ok) {
        return 1
    }
    return 0
}
