// expect: firstZero::1 ## while ## A and B ## i < xs.size ;; xs[i] != 0 ## ok
fun firstZero(xs: List<Int>): Int {
    var i = 0
    while (i < xs.size && xs[i] != 0) {
        i += 1
    }
    return i
}
