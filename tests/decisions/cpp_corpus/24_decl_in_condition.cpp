// expect: narrow::1 ## if ## A and B ## x ;; y ## ok
int *next();

int narrow(bool x, bool y) {
    int n = 0;
    while (int *p = next()) {
        n += *p;
    }
    if (bool both = x && y) {
        n++;
    }
    return n;
}
