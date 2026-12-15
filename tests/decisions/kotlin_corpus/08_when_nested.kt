// expect: deep::1 ## if ## A and B ## b ;; c ## ok
fun deep(a: Boolean, b: Boolean, c: Boolean): Int {
    when {
        a -> {
            when {
                b && c -> return 1
                else -> return 2
            }
        }
        else -> return 3
    }
}
