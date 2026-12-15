// expect: Level.HIGH.allowed::1 ## return ## A or B ## n > 5 ;; strict ## ok
// expect: Level.allowed::1 ## return ## A and not B ## n < cap ;; strict ## ok
enum Level {
    LOW(1, false),
    HIGH(9, true) {
        @Override
        boolean allowed(int n) {
            return n > 5 || strict;
        }
    };

    final int cap;
    final boolean strict;

    Level(int cap, boolean strict) {
        this.cap = cap;
        this.strict = strict;
    }

    boolean allowed(int n) {
        return n < cap && !strict;
    }
}
