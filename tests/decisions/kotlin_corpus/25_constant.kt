// expect: konst::1 ## if ## A and B ## true ;; DEBUG ## ok
const val DEBUG = false

fun konst(): Int {
    if (true && DEBUG) {
        return 1
    }
    return 0
}
