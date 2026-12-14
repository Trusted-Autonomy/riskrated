// expect: spin::1 ## do-while ## A and B ## n < 9 ;; go ## ok
int spin(int n, bool go) {
    do {
        ++n;
    } while (n < 9 && go);
    return n;
}
