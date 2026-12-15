// expect: Text.f::1 ## if ## A and B ## a ;; b ## ok
// expect: Text.f::2 ## return ## A or B ## s.equals("a && b") ;; t ## ok
class Text {
    boolean f(boolean a, boolean b, String s, boolean t) {
        if (a   /* first */ &&
            // second
            b) {
            return false;
        }
        return s.equals("a && b") || t;
    }
}
