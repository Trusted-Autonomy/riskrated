// expect: cast::1 ## return ## A and B ## static_cast<bool>(a) ;; bool(b) ## ok
bool cast(int a, int b) {
    return static_cast<bool>(a) && bool(b);
}
