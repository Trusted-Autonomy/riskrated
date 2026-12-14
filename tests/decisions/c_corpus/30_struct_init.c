// expect: make::1 ## other ## A and B ## a ;; b ## ok
struct pair {
    int both;
    int one;
};

struct pair make(int a, int b) {
    struct pair p = { .both = a && b, .one = a };
    return p;
}
