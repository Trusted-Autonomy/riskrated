// expect: regions::1 ## if ## A and B ## a ;; b ## ok ## notes: pp
// expect: regions::2 ## if ## A or B ## a ;; b ## ok ## notes: pp
#define FAST 1

int regions(bool a, bool b) {
#if FAST
    if (a && b) {
        return 1;
    }
#else
    if (a || b) {
        return 2;
    }
#endif
    return 0;
}
