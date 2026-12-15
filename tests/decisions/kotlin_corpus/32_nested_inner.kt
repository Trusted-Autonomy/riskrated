// expect: Outer.Nested.f::1 ## return ## A or B ## a ;; b ## ok
// expect: Outer.Inner.g::1 ## return ## A and B ## a ;; b ## ok
class Outer {
    class Nested {
        fun f(a: Boolean, b: Boolean) = a || b
    }

    inner class Inner {
        fun g(a: Boolean, b: Boolean) = a && b
    }
}
