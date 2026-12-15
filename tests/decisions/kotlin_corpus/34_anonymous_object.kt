// expect: both.test::1 ## return ## A and B ## a ;; b ## ok
// expect: make.<anonymous>.test::1 ## return ## A or B ## a ;; b ## ok
interface Check {
    fun test(a: Boolean, b: Boolean): Boolean
}

val both = object : Check {
    override fun test(a: Boolean, b: Boolean): Boolean {
        return a && b
    }
}

fun make(): Check {
    return object : Check {
        override fun test(a: Boolean, b: Boolean): Boolean {
            return a || b
        }
    }
}
