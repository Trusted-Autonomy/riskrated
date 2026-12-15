// expect: both2::bit1 ## return ## A and B ## a ;; n > 3 ## ok ## notes: bit
fun both2(a: Boolean, n: Int): Boolean {
    val r = a and (n > 3)
    return r
}
