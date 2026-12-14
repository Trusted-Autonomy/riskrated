// expect: pick::1 ## if ## A and B ## a ;; b ## ok
template <typename T>
int pick(T a, bool b) {
    if constexpr (sizeof(T) == 4 && true) {
        if (a && b) {
            return 1;
        }
    }
    return 0;
}

int use() { return pick<int>(1, true); }
