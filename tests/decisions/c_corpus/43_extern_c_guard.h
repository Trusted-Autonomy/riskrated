// expect: both::1 ## return ## A and B ## a ;; b ## ok
#ifndef EXTERN_C_GUARD_H
#define EXTERN_C_GUARD_H

#ifdef __cplusplus
extern "C" {
#endif

static inline int both(int a, int b) {
    return a && b;
}

#ifdef __cplusplus
}
#endif

#endif
