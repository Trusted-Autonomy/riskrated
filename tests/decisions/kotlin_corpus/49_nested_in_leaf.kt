// expect: nest::1 ## return ## A and B ## a ;; xs.any { it > 0 && it < 5 } ## ok
// expect: nest::closure1 ## return ## A and B ## it > 0 ;; it < 5 ## ok
fun nest(xs: List<Int>, a: Boolean): Boolean {
    return a && xs.any { it > 0 && it < 5 }
}
