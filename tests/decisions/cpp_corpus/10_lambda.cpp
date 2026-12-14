// expect: run::closure1 ## return ## A and B ## x > 0 ;; x < 10 ## ok
// expect: run::1 ## if ## A or B ## n > 5 ;; n < -5 ## ok
int run(int n) {
    auto in_range = [](int x) { return x > 0 && x < 10; };
    if (n > 5 || n < -5) {
        return 1;
    }
    return in_range(n) ? 2 : 3;
}
