// expect: Boot.<clinit>::1 ## if ## (A and B) or C ## on ;; level > 2 ;; level < 0 ## ok
// expect: Boot.<clinit>::2 ## assign ## A and B ## on ;; level == 1 ## unanalyzable: assigned to a field
// expect: Boot.<init>::1 ## assign ## A or B ## level > 0 ;; on ## unanalyzable: assigned to a field
// expect: Boot.<init>::2 ## if ## A and B ## inst ;; on ## ok
class Boot {
    static boolean on;
    static int level;

    static {
        if (on && level > 2 || level < 0) {
            level = 0;
        }
    }

    static final boolean DEBUG = on && level == 1;
    boolean inst = level > 0 || on;

    {
        if (inst && on) {
            level++;
        }
    }
}
