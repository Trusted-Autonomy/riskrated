// expect: Merge.f::1 ## if ## A and B ## a ;; b ## ok
class Merge {
    int f(boolean a, boolean b) {
        boolean ok = a && b;
        if (ok) {
            return 1;
        }
        return 0;
    }
}
