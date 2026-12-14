// expect: both::1 ## return ## A and B ## a ;; b ## ok
#ifndef HEADER_INLINE_H
#define HEADER_INLINE_H

static inline int both(int a, int b) {
    return a && b;
}

#endif
