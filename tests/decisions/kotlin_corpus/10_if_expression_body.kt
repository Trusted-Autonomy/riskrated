// expect: bigger::1 ## ternary ## A and B ## a > 0 ;; b > 0 ## ok
fun bigger(a: Int, b: Int) = if (a > 0 && b > 0) a + b else 0
