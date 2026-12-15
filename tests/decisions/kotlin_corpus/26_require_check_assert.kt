// expect: setup::1 ## assert ## A and B ## a > 0 ;; b > 0 ## ok
// expect: setup::2 ## assert ## A or B ## a != b ;; a == 0 ## ok
// expect: setup::3 ## assert ## A and B ## a < 100 ;; b < 100 ## ok
fun setup(a: Int, b: Int) {
    require(a > 0 && b > 0) { "bad" }
    check(a != b || a == 0)
    assert(a < 100 && b < 100)
}
