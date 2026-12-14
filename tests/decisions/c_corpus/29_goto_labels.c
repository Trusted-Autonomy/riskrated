// expect: jump::1 ## assign ## A and B ## a ;; b ## unanalyzable: the function uses labels
int jump(int a, int b) {
    int ok = a && b;
    if (a < 0) {
        goto out;
    }
    if (ok) {
        return 1;
    }
out:
    return 0;
}
