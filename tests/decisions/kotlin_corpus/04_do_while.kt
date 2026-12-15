// expect: spin::1 ## while ## A or not B ## i > 0 ;; stop ## ok
fun spin(n: Int, stop: Boolean): Int {
    var i = n
    do {
        i -= 1
    } while (i > 0 || !stop)
    return i
}
