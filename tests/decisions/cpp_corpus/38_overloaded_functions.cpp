// expect: f::1 ## if ## A and B ## a ;; b ## ok
// expect: f::2 ## if ## A or B ## a ;; 1 ## unanalyzable: constant after folding literal operand(s)
int f(bool a, bool b) {
    if (a && b) {
        return 1;
    }
    return 0;
}

int f(bool a, int) {
    if (a || 1) {
        return 2;
    }
    return 0;
}
