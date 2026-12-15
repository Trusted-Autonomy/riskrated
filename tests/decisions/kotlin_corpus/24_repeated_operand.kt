// expect: rep::1 ## if ## (A and B) or (not A and C) ## a ;; b ;; c ## ok
fun rep(a: Boolean, b: Boolean, c: Boolean): Boolean {
    if ((a && b) || (!a && c)) {
        return true
    }
    return false
}
