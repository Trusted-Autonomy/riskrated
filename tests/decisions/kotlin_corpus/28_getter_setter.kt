// expect: Box.get:big::1 ## return ## A and B ## w > 10 ;; h > 10 ## ok
// expect: Box.set:ok::1 ## if ## A or B ## value ;; w > 0 ## ok
class Box(var w: Int, var h: Int) {
    val big: Boolean
        get() = w > 10 && h > 10

    var ok: Boolean = true
        set(value) {
            if (value || w > 0) {
                field = value
            }
        }
}
