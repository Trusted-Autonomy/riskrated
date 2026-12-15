// expect: count::1 ## if ## A and B ## x > lo ;; x % 2 == 0 ## ok
fun count(xs: List<Int>, lo: Int): Int {
    var n = 0
    for (x in xs) {
        if (x > lo && x % 2 == 0) {
            n += 1
        }
    }
    return n
}
