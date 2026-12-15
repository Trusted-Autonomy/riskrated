// expect: Neg.twice::1 ## return ## A and B ## a ;; b ## ok
// expect: Neg.demorgan::1 ## return ## not (not A or not B) ## a ;; b ## ok
class Neg {
    boolean twice(boolean a, boolean b) {
        return !!(a && b);
    }

    boolean demorgan(boolean a, boolean b) {
        return !(!a || !b);
    }
}
