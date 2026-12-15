// expect: keep::closure1 ## return ## A and B ## it > lo ;; it < hi ## ok
fun keep(xs: List<Int>, lo: Int, hi: Int): List<Int> {
    return xs.filter { it > lo && it < hi }
}
