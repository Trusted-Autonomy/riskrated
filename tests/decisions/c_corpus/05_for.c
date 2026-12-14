// expect: scan::1 ## for ## A and B ## i < n ;; ok ## ok
int scan(int n, int ok) {
    int i;
    int total = 0;
    for (i = 0; i < n && ok; i++) {
        total += i;
    }
    return total;
}
