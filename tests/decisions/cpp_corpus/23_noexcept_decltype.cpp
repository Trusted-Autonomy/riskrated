// expect: (none)
constexpr bool kFlag = true;

void quiet() noexcept(kFlag && !kFlag) {}

int probe(int a, int b) {
    decltype(a && b) r = true;
    return sizeof(a || b) + r;
}
