// expect: Flat.all::1 ## return ## A and B and C ## a ;; b ;; c ## ok
// expect: Flat.any::1 ## return ## A or B or C ## a ;; b ;; c ## ok
// expect: Flat.right::1 ## return ## A and B and C ## a ;; b ;; c ## ok
class Flat {
    boolean all(boolean a, boolean b, boolean c) {
        return a && b && c;
    }

    boolean any(boolean a, boolean b, boolean c) {
        return a || b || c;
    }

    boolean right(boolean a, boolean b, boolean c) {
        return a && (b && c);
    }
}
