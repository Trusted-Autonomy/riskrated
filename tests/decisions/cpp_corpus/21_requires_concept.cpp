// expect: (none)
template <typename T>
concept Small = sizeof(T) < 8 && sizeof(T) > 0;

template <typename T>
    requires(sizeof(T) > 1 && sizeof(T) < 16)
int sized(T v) {
    return static_cast<int>(v);
}

int use() { return sized<short>(1); }
