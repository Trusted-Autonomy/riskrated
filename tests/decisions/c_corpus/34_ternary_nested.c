// expect: tern::1 ## ternary ## A and B ## b ;; c ## ok
int tern(int a, int b, int c) {
    int x = a ? (b && c ? 1 : 2) : 3;
    int y = a ? 4 : 5;
    return x + y;
}
