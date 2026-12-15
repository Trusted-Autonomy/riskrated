// expect: mixed2::bit1 ## return ## A and (B or C) ## a ;; b ;; c ## ok ## notes: bit
fun mixed2(a: Boolean, b: Boolean, c: Boolean): Boolean {
    return a && (b or c)
}
