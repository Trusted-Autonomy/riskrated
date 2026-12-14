// expect: ready::1 ## if ## A and B ## a ;; b ## ok
// expect: negated::1 ## if ## not (A or B) ## a ;; b ## ok
int ready(int a, int b) {
    int ok = a && b;
    if (ok) {
        return 1;
    }
    return 0;
}

int negated(int a, int b) {
    int bad = a || b;
    if (!bad) {
        return 1;
    }
    return 0;
}
