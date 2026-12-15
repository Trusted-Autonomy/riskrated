// expect: Flags.both::1 ## assign ## A and B ## a ;; b ## unanalyzable: initializes property
// expect: Flags.lazyOne::closure1 ## return ## A or B ## a ;; b ## ok
class Flags(val a: Boolean, val b: Boolean) {
    val both = a && b
    val lazyOne: Boolean by lazy { a || b }
}
