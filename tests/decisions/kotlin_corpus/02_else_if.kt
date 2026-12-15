// expect: grade::1 ## if ## A or B ## s >= 90 ;; s < 0 ## ok
// expect: grade::2 ## if ## A and not B ## s >= 80 ;; late ## ok
fun grade(s: Int, late: Boolean): String {
    if (s >= 90 || s < 0) {
        return "A"
    } else if (s >= 80 && !late) {
        return "B"
    }
    return "C"
}
