// expect: (none)
constexpr int A = 1;
constexpr int B = 2;

static_assert(A && B, "both");

int fixed() {
    static_assert(A || B, "either");
    return A + B;
}
