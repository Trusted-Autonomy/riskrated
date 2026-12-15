// expect: Holder.update::1 ## assign ## A and B ## a ;; b ## unanalyzable: assigned by `=`
class Holder {
    var flag = false

    fun update(a: Boolean, b: Boolean) {
        flag = a && b
    }
}
