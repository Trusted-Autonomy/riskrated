// expect: Forms.either::1 ## return ## A or B ## a ;; b ## ok
// expect: Forms.mix::1 ## assign ## A and not B ## a ;; b ## unanalyzable: assigned by `=`
// expect: Forms.mix::2 ## argument ## A or B ## a ;; c ## ok
class Forms {
    boolean either(boolean a, boolean b) {
        return a || b;
    }

    void mix(boolean a, boolean b, boolean c) {
        boolean x;
        x = a && !b;
        System.out.println(a || c);
    }
}
