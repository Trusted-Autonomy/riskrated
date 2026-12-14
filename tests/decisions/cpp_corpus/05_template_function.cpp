// expect: both::1 ## return ## A and B ## a > T() ;; b ## ok
template <typename T>
bool both(T a, T b) {
    return a > T() && b;
}

bool use() {
    return both<int>(1, 2) ? true : false;
}
