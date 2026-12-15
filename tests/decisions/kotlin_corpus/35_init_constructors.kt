// expect: Conf.<init>::1 ## other ## A and B ## a > 0 ;; a < 9 ## ok
// expect: Conf.<init>::2 ## if ## A or B ## a > 5 ;; strict ## ok
// expect: Conf.<init>::3 ## argument ## A and B ## x ;; y ## ok
class Conf(val a: Int, val strict: Boolean = a > 0 && a < 9) {
    val limit: Int = 3

    init {
        if (a > 5 || strict) {
            println("big")
        }
    }

    constructor(x: Boolean, y: Boolean) : this(1, x && y) {
        println(x)
    }
}
