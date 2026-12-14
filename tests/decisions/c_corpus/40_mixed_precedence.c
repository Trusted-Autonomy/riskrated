// expect: mixed::1 ## return ## (A and B) or (C and D) ## a ;; b ;; c ;; d ## ok
int mixed(int a, int b, int c, int d) {
    return a && b || c && d;
}
