// expect: flat::1 ## if ## A and B and C ## a ;; b ;; c ## ok
// expect: flat::2 ## return ## A or B or C ## a ;; b ;; c ## ok
int flat(int a, int b, int c) {
    if (a && (b && c)) {
        return 1;
    }
    return a || (b || c);
}
