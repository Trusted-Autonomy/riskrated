// expect: konst::1 ## if ## A ## DEBUG ## ok
const val DEBUG = false

fun konst(): Int {
    if (true && DEBUG) {
        return 1
    }
    return 0
}
