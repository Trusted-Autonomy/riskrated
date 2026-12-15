// expect: both::bit1 ## if ## A and B ## a > 0 ;; b > 0 ## ok ## notes: bit
fun both(a: Int, b: Int): Boolean {
    if ((a > 0) and (b > 0)) {
        return true
    }
    return false
}
