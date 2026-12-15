// expect: (none)
class Plain {
    int f(boolean ok, int a, int b, int flags) {
        if (ok) {
            return 1;
        }
        if (!ok) {
            return 2;
        }
        boolean same = a == b;
        int low = flags & 0xFF;
        int pick = ok ? a : b;
        while (a < b) {
            a++;
        }
        return same ? low : pick;
    }
}
