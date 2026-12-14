// expect: runtime::1 ## return ## A and B ## a ;; b ## ok
constexpr bool kBoth = true && false;
constinit int kInit = (1 && 1) ? 1 : 0;

constexpr int twice(int v) {
    constexpr bool c = true || false;
    return c ? v * 2 : v;
}

bool runtime(bool a, bool b) {
    return a && b;
}
