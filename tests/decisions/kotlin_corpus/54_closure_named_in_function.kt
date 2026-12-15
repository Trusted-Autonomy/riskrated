// expect: mk.f::1 ## return ## A and B ## x > 0 ;; x < 9 ## ok
fun mk(): (Int) -> Boolean {
    val f = { x: Int -> x > 0 && x < 9 }
    return f
}
