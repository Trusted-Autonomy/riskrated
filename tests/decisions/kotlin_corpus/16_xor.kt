// expect: diff::1 ## if ## A ## a xor b ## unanalyzable: infix `xor`
fun diff(a: Boolean, b: Boolean): Int {
    if (a xor b) {
        return 1
    }
    return 0
}
