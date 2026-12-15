// expect: Config.enabled::1 ## return ## A and not B ## a ;; b ## ok
object Config {
    fun enabled(a: Boolean, b: Boolean): Boolean {
        return a && !b
    }
}
