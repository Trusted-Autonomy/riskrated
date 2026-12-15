// expect: scan::closure1 ## if ## A and B ## it > lim ;; it < 100 ## ok
// expect: scan::closure2 ## return ## A or B ## it > lim ;; it < 0 ## ok
fun scan(xs: List<Int>, lim: Int): Int {
    xs.forEach {
        if (it > lim && it < 100) return@forEach
    }
    val r = xs.map {
        return@map it > lim || it < 0
    }
    return r.size
}
