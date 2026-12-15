// expect: Mode.FAST.ok::1 ## return ## A and B ## a ;; b ## ok
// expect: Mode.ok::1 ## return ## A or B ## a ;; b ## ok
enum class Mode {
    FAST {
        override fun ok(a: Boolean, b: Boolean): Boolean {
            return a && b
        }
    },
    SLOW;

    open fun ok(a: Boolean, b: Boolean): Boolean {
        return a || b
    }
}
