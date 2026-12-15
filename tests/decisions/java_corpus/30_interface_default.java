// expect: Rule.both::1 ## return ## A and B ## test(a) ;; test(b) ## ok
// expect: Rule.in::1 ## return ## A and B ## n >= lo ;; n <= hi ## ok
// expect: Rule.<clinit>::1 ## assign ## A and B ## true ;; Boolean.getBoolean("x") ## unanalyzable: assigned to a field
interface Rule {
    boolean test(int n);

    default boolean both(int a, int b) {
        return test(a) && test(b);
    }

    static boolean in(int n, int lo, int hi) {
        return n >= lo && n <= hi;
    }

    boolean DEFAULT = true && Boolean.getBoolean("x");
}
