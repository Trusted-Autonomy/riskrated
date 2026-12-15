// expect: Over.m::1 ## return ## A and B ## a ;; b ## ok
// expect: Over.m::2 ## return ## A or B ## a > 0 ;; b > 0 ## ok
// expect: Over.<init>::1 ## if ## A and B ## a ;; b ## ok
// expect: Over.<init>::2 ## if ## A or B ## a > 0 ;; a < -5 ## ok
class Over {
    boolean m(boolean a, boolean b) {
        return a && b;
    }

    boolean m(int a, int b) {
        return a > 0 || b > 0;
    }

    Over(boolean a, boolean b) {
        if (a && b) {
            m(a, b);
        }
    }

    Over(int a) {
        if (a > 0 || a < -5) {
            m(a, a);
        }
    }
}
