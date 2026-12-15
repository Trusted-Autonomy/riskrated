// expect: check::1 ## if ## A and B ## x > 0 ;; y > 0 ## ok
fun check(x: Int, y: Int): Boolean {
    if (x > 0 && y > 0) {
        return true
    }
    return false
}
