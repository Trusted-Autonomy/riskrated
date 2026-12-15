// expect: mixed::1 ## return ## A and B ## c ;; a xor b ## ok
fun mixed(a: Boolean, b: Boolean, c: Boolean): Boolean {
    return c && (a xor b)
}
