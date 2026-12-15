// expect: Deep.rank::1 ## ternary ## A and B ## a ;; b ## ok
// expect: Deep.rank::2 ## ternary ## A or B ## c ;; d ## ok
class Deep {
    int rank(boolean a, boolean b, boolean c, boolean d) {
        return a && b ? (c || d ? 1 : 2) : 3;
    }
}
