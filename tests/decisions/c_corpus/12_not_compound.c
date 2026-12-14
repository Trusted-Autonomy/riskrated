// expect: deny::1 ## if ## not (A and B) ## a ;; b ## ok
// expect: deny::2 ## return ## not A and not B ## a ;; b ## ok
int deny(int a, int b) {
    if (!(a && b)) {
        return 0;
    }
    return !a && !b;
}
