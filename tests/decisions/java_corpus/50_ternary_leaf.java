// expect: Leaf.f::1 ## if ## A and B ## a ;; b ? c : d ## ok
class Leaf {
    int f(boolean a, boolean b, boolean c, boolean d) {
        if (a && (b ? c : d)) {
            return 1;
        }
        return 0;
    }
}
