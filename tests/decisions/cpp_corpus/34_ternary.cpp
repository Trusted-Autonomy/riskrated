// expect: pick::1 ## ternary ## A or B ## a ;; b ## ok
int pick(bool a, bool b) {
    return (a || b) ? 1 : 2;
}
