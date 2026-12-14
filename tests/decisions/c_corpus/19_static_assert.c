// expect: (none)
enum { A = 1, B = 2 };

_Static_assert(A && B, "both set");

int fixed(void) {
    _Static_assert(A || B, "either set");
    return A + B;
}
