// expect: label::1 ## template ## A and B ## a ;; b ## ok
fun label(a: Boolean, b: Boolean): String {
    return "ok=${a && b}"
}
