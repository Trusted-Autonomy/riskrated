// expect: Rep.contradiction::1 ## return ## A and not A ## a ## ok
// expect: Rep.twice::1 ## return ## (A and A) or B ## x > 0 ;; y ## ok
// expect: Rep.spaced::1 ## return ## A or A ## n == 1 ## ok
class Rep {
    boolean contradiction(boolean a) {
        return a && !a;
    }

    boolean twice(int x, boolean y) {
        return x > 0 && x > 0 || y;
    }

    boolean spaced(int n) {
        return n == 1 || n   ==  1;
    }
}
