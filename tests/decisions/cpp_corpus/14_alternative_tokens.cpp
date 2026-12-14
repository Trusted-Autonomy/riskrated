// expect: alt::1 ## if ## not A and B ## a ;; b ## ok
// expect: alt::2 ## return ## A or B ## a ;; b ## ok
bool alt(bool a, bool b) {
    if (not a and b) {
        return true;
    }
    return a or b;
}
