// expect: norm::1 ## argument ## A and B ## a ;; b ## ok
int expect(int v, int hint);

int norm(int a, int b) {
    return expect(!!(a && b), 1);
}
