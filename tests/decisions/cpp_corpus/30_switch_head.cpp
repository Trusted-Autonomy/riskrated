// expect: sw::1 ## switch ## A and B ## a ;; b ## ok
int sw(bool a, bool b) {
    switch (a && b) {
    case true:
        return 1;
    default:
        return 0;
    }
}
