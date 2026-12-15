// expect: outer.inner::1 ## return ## A and B ## b > 0 ;; a > 0 ## ok
// expect: outer::1 ## return ## A or B ## inner(a) ;; a < 0 ## ok
fun outer(a: Int): Boolean {
    fun inner(b: Int): Boolean {
        return b > 0 && a > 0
    }
    return inner(a) || a < 0
}
