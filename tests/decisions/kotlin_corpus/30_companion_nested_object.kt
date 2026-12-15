// expect: Util.Companion.both::1 ## return ## A and B ## a ;; b ## ok
// expect: Util.Named.either::1 ## return ## A or B ## a ;; b ## ok
class Util {
    companion object {
        fun both(a: Boolean, b: Boolean): Boolean {
            return a && b
        }
    }

    object Named {
        fun either(a: Boolean, b: Boolean): Boolean {
            return a || b
        }
    }
}
