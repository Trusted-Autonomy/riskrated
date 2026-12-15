// expect: Policy.allows::1 ## return ## A or B ## a ;; b ## ok
interface Policy {
    fun allows(a: Boolean, b: Boolean): Boolean {
        return a || b
    }
}
