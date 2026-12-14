// expect: choose::1 ## ternary ## A and B ## a ;; b ## ok
int choose(int a, int b, int x, int y) {
    return (a && b) ? x : y;
}
