// expect: Pick.choose::1 ## ternary ## A and B ## a ;; b ## ok
// expect: Pick.both::1 ## ternary ## A or B ## c ;; d ## ok
class Pick {
    int choose(boolean a, boolean b) {
        return a && b ? 1 : 2;
    }

    int both(boolean c, boolean d) {
        int x = c || d ? 10 : 20;
        return x;
    }
}
