// expect: safe::1 ## if ## A and B ## a > 0 ;; b > 0 ## ok
// expect: safe::2 ## if ## A or B ## a < 0 ;; b < 0 ## ok
fun safe(a: Int, b: Int): Int {
    try {
        if (a > 0 && b > 0) {
            return 1
        }
    } catch (e: Exception) {
        if (a < 0 || b < 0) {
            return 2
        }
    } finally {
        println(a)
    }
    return 0
}
