// expect: pick::1 ## ternary ## A and B ## a > b ;; b > 0 ## ok
fun pick(a: Int, b: Int): Int {
    val m = if (a > b && b > 0) a else b
    return m
}
