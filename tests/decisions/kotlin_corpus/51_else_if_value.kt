// expect: tier::1 ## ternary ## A and B ## a > 0 ;; b > 0 ## ok
// expect: tier::2 ## ternary ## A or B ## a > 0 ;; b > 0 ## ok
fun tier(a: Int, b: Int): Int {
    return if (a > 0 && b > 0) 2 else if (a > 0 || b > 0) 1 else 0
}
