// expect: nest::1 ## if ## A and B ## a ;; b ## ok
// expect: nest::2 ## while ## A or B ## c ;; d ## ok
// expect: nest::3 ## if ## A and B ## e > 0 ;; f > 0 ## ok
int nest(int a, int b, int c, int d, int e, int f) {
    int total = 0;
    if (a && b) {
        while (c || d) {
            c--;
            if (e > 0 && f > 0) {
                total++;
            }
        }
    }
    return total;
}
