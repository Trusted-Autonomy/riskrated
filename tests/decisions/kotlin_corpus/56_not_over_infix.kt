// expect: nb::bit1 ## return ## not (A and B) ## a > 0 ;; b > 0 ## ok ## notes: bit
fun nb(a: Int, b: Int): Boolean {
    return !((a > 0) and (b > 0))
}
