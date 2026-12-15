// expect: Merge.f::1 ## if ## not (A or B) and C ## a ;; b ;; c ## ok
class Merge {
    int f(boolean a, boolean b, boolean c) {
        boolean ok = a || b;
        if (!ok && c) {
            return 1;
        }
        return 0;
    }
}
