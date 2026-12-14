// expect: either::1 ## return ## A or B ## a ;; b ## ok
// expect: merged::1 ## return ## A and B ## a ;; b ## ok
int either(int a, int b) {
    return a || b;
}

int merged(int a, int b) {
    int r = a && b;
    return r;
}
