// expect: hot::1 ## if ## A and B ## a ;; b ## ok
int hot(bool a, bool b) {
    if (a && b) [[likely]] {
        return 1;
    }
    return 0;
}
