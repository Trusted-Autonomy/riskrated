// expect: rep::1 ## if ## (A and B) or A ## x > 0 ;; x < 10 ## ok
int rep(int x) {
    if ((x > 0 && x < 10) || x > 0) {
        return 1;
    }
    return 0;
}
