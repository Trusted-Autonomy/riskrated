// expect: gate::1 ## if ## A and B ## a ;; b ## ok
int gate(int a, int b) {
    if (a && b) {
        return 1;
    }
    return 0;
}
