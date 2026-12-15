// expect: ok::1 ## return ## A and B and C ## u != null ;; u.name != null ;; u.name.length > 2 ## ok
class User(val name: String?)

fun ok(u: User?): Boolean {
    return u != null && u.name != null && u.name.length > 2
}
