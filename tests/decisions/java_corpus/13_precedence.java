// expect: Prec.mixed::1 ## return ## A or (B and C) ## a ;; b ;; c ## ok
// expect: Prec.grouped::1 ## return ## (A or B) and C ## a ;; b ;; c ## ok
class Prec {
    boolean mixed(boolean a, boolean b, boolean c) {
        return a || b && c;
    }

    boolean grouped(boolean a, boolean b, boolean c) {
        return (a || b) && c;
    }
}
