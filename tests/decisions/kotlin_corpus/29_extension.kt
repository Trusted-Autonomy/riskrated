// expect: List.allBig::1 ## return ## A and B ## isNotEmpty() ;; all { it > n } ## ok
// expect: String.get:shortOk::1 ## return ## A or B ## length < 5 ;; isEmpty() ## ok
fun List<Int>.allBig(n: Int): Boolean = isNotEmpty() && all { it > n }

val String.shortOk: Boolean
    get() = length < 5 || isEmpty()
