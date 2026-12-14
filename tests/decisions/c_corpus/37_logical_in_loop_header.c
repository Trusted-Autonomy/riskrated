// expect: multi::1 ## for ## A and B ## i < n ;; j > 0 ## ok
int multi(int n) {
    int total = 0;
    for (int i = 0, j = n; i < n && j > 0; i++, j--) {
        total += i + j;
    }
    return total;
}
