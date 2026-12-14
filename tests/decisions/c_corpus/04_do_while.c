// expect: spin::1 ## do-while ## A or B ## n < 3 ;; stop ## ok
int spin(int n, int stop) {
    do {
        n++;
    } while (n < 3 || stop);
    return n;
}
