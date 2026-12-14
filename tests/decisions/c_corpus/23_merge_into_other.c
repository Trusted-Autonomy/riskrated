// expect: join::1 ## if ## A and B and C ## a ;; b ;; c ## ok
int join(int a, int b, int c) {
    int ok = a && b;
    if (ok && c) {
        return 1;
    }
    return 0;
}
