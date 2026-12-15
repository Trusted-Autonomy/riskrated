// expect: kind::1 ## if ## A and B ## a > 0 ;; b > 0 ## ok
// expect: kind::2 ## if ## A or B ## a > 0 ;; b > 0 ## ok
fun kind(a: Int, b: Int): String {
    return when {
        a > 0 && b > 0 -> "both"
        a > 0 || b > 0 -> "one"
        else -> "none"
    }
}
