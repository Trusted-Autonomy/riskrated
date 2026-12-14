// expect: alt::1 ## return ## A and B ## a ;; b ## ok ## notes: pp
// expect: alt::2 ## return ## A or B ## a ;; b ## ok ## notes: pp
// expect: alt::3 ## return ## not A or B ## a ;; b ## ok ## notes: pp
#define MODE 2

#if MODE == 1 && defined(ONE)
int alt(int a, int b) { return a && b; }
#elif MODE == 2
int alt(int a, int b) { return a || b; }
#else
int alt(int a, int b) { return !a || b; }
#endif
