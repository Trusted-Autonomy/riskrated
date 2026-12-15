// expect: Range.<init>::1 ## if ## A or B ## lo > hi ;; lo < 0 ## ok
// expect: Range.contains::1 ## return ## A and B ## n >= lo ;; n <= hi ## ok
// expect: Range.valid::1 ## return ## A and B ## lo <= hi ;; lo >= 0 ## ok
record Range(int lo, int hi) {
    Range {
        if (lo > hi || lo < 0) {
            throw new IllegalArgumentException("bad");
        }
    }

    boolean contains(int n) {
        return n >= lo && n <= hi;
    }

    static boolean valid(int lo, int hi) {
        return lo <= hi && lo >= 0;
    }
}
