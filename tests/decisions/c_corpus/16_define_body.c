// expect: <module>::1 ## other ## A ## #define BOTH(a, b) ((a) && (b)) ## unanalyzable: inside #define BOTH
// expect: <module>::2 ## other ## A ## #define READY (1 || 2) ## unanalyzable: inside #define READY
// expect: use::1 ## if ## A and B ## BOTH(x, y) ;; z ## unanalyzable: an operand is a macro-like call BOTH(...)
#define BOTH(a, b) ((a) && (b))
#define READY (1 || 2)
#define PLAIN 3
#define SQUARE(x) ((x) * (x))

int use(int x, int y, int z) {
    if (BOTH(x, y) && z) {
        return PLAIN + SQUARE(2) + READY;
    }
    return 0;
}
