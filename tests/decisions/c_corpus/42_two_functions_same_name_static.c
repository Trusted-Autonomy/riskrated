// expect: first::1 ## if ## A and B ## a ;; b ## ok
// expect: second::1 ## if ## A or B ## a ;; b ## ok
// expect: second::2 ## if ## A and B ## a ;; b ## ok
static int first(int a, int b) {
    if (a && b) {
        return 1;
    }
    return 0;
}

static int second(int a, int b) {
    if (a || b) {
        return 1;
    }
    if (a && b) {
        return 2;
    }
    return 0;
}
