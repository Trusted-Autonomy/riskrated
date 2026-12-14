// expect: host::Local::test::1 ## return ## A and B ## a ;; b ## ok
int host() {
    struct Local {
        static bool test(bool a, bool b) { return a && b; }
    };
    return Local::test(true, false) ? 1 : 0;
}
