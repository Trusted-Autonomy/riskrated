// expect: Nest.f::1 ## if ## A or B ## switch (k) { case 1 -> a && b; default -> c; } ;; d ## ok
// expect: Nest.f::2 ## other ## A and B ## a ;; b ## ok
class Nest {
    int f(int k, boolean a, boolean b, boolean c, boolean d) {
        if (switch (k) { case 1 -> a && b; default -> c; } || d) {
            return 1;
        }
        return 0;
    }
}
