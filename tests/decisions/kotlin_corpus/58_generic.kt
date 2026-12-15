// expect: between::1 ## return ## A and B ## x >= lo ;; x <= hi ## ok
fun <T : Comparable<T>> between(x: T, lo: T, hi: T): Boolean {
    return x >= lo && x <= hi
}
