// expect: Neg.nand::1 ## if ## not (A and B) ## a ;; b ## ok
// expect: Neg.either::1 ## return ## not A or not B ## a ;; b ## ok
class Neg {
    int nand(boolean a, boolean b) {
        if (!(a && b)) {
            return 1;
        }
        return 0;
    }

    boolean either(boolean a, boolean b) {
        return !a || !b;
    }

    int lone(boolean a) {
        if (!a) {
            return 1;
        }
        return 0;
    }
}
