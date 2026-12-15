// expect: neg::1 ## return ## not (A and B) ## a ;; b ## ok
fun neg(a: Boolean, b: Boolean): Boolean {
    return !(a && b)
}
