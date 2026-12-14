// expect: (none)
#define SQUARE(x) ((x) * (x))

int use(int a, int n) {
    n += SQUARE(a);
    return n;
}
