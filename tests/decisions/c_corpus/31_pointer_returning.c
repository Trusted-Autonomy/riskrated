// expect: pick::1 ## if ## A or B ## a ;; b ## ok
static int one(int v) { return v; }
static int two(int v) { return v + 1; }

static int (*pick(int a, int b))(int) {
    if (a || b) {
        return one;
    }
    return two;
}
