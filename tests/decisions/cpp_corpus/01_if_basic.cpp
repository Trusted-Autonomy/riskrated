// expect: gate::1 ## if ## A and B ## a ;; b ## ok
bool gate(bool a, bool b) {
    if (a && b) {
        return true;
    }
    return false;
}
