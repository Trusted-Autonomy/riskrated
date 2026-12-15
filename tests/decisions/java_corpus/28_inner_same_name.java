// expect: Outer.ok::1 ## return ## A and B ## a ;; b ## ok
// expect: Outer.Inner.ok::1 ## return ## A or B ## c ;; d ## ok
// expect: Outer.Nested.ok::1 ## return ## A and not B ## e ;; f ## ok
class Outer {
    boolean ok(boolean a, boolean b) {
        return a && b;
    }

    class Inner {
        boolean ok(boolean c, boolean d) {
            return c || d;
        }
    }

    static class Nested {
        boolean ok(boolean e, boolean f) {
            return e && !f;
        }
    }
}
