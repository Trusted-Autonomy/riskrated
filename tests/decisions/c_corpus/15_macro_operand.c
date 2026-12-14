// expect: probe::1 ## if ## A and B ## CHECK(a) ;; b ## unanalyzable: an operand is a macro-like call CHECK(...)
#define CHECK(x) ((x) != 0)

int probe(int a, int b) {
    if (CHECK(a) && b) {
        return 1;
    }
    return 0;
}
