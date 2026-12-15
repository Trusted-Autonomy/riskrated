// expect: typed::1 ## return ## A and B and C ## x is String ;; r in 1..9 ;; x !is Int ## ok
fun typed(x: Any, r: Int): Boolean {
    return x is String && r in 1..9 && x !is Int
}
