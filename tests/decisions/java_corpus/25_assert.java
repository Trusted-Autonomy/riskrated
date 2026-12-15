// expect: Checks.f::1 ## assert ## A and B ## a ;; b ## ok ## notes: assert
// expect: Checks.f::2 ## other ## A or B ## c ;; d ## ok
class Checks {
    void f(boolean a, boolean b, boolean c, boolean d) {
        assert a && b : "msg " + (c || d);
        assert a;
    }
}
