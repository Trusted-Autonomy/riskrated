// expect: <module>::1 ## other ## A ## #define BOTH(a, b) ((a) and (b)) ## unanalyzable: inside #define BOTH
#define BOTH(a, b) ((a) and (b))
#define NEITHER(a, b) (!(a))

int use(bool a, bool b) {
    return NEITHER(a, b) ? 1 : 2;
}
