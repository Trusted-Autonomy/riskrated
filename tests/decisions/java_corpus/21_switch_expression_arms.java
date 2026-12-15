// expect: Days.count::1 ## ternary ## A and B ## leap ;; strict ## ok
// expect: Days.count::2 ## if ## A or B ## d > 12 ;; d < 1 ## ok
class Days {
    int count(int d, boolean leap, boolean strict) {
        return switch (d) {
            case 2 -> leap && strict ? 29 : 28;
            case 4, 6 -> 30;
            default -> {
                if (d > 12 || d < 1) {
                    yield -1;
                }
                yield 31;
            }
        };
    }
}
