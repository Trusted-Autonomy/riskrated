// expect: cls::1 ## if ## A or B ## c == 'a' ;; c == 'e' ## ok
// expect: cls::2 ## if ## A and B ## up ;; c == 'z' ## ok
fun cls(c: Char, up: Boolean): Int {
    return when {
        c == 'a', c == 'e' -> 1
        up && c == 'z' -> 2
        else -> 0
    }
}
