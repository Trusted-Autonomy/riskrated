// expect: safe::1 ## if ## A and B ## a ;; b ## ok
// expect: safe::2 ## return ## A or B ## a ;; b ## ok
int safe(bool a, bool b) {
    try {
        if (a && b) {
            throw 1;
        }
    } catch (int) {
        return a || b;
    }
    return 0;
}
