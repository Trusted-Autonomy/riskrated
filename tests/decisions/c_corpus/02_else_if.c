// expect: pick::1 ## if ## A and B ## a ;; b ## ok
// expect: pick::2 ## if ## A or B ## c ;; d ## ok
int pick(int a, int b, int c, int d) {
    if (a && b) {
        return 1;
    } else if (c || d) {
        return 2;
    } else {
        return 3;
    }
}
