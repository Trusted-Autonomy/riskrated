// expect: regions::1 ## if ## A and B ## a ;; b ## ok ## notes: pp
// expect: regions::2 ## if ## A or B ## a ;; b ## ok ## notes: pp
// expect: regions::3 ## return ## A and B ## a ;; b ## ok
#define DEBUG 1

int regions(int a, int b) {
#ifdef DEBUG
    if (a && b) {
        return 1;
    }
#else
    if (a || b) {
        return 2;
    }
#endif
    return a && b;
}
