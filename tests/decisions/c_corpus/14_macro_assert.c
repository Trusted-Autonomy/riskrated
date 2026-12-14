// expect: guarded::1 ## expression-statement ## A ## assert(a && b) ## unanalyzable: inside macro-like call assert(...)
// expect: guarded::2 ## if ## A ## LIKELY(a && b) ## unanalyzable: inside macro-like call LIKELY(...)
#include <assert.h>

#define LIKELY(x) __builtin_expect(!!(x), 1)

int guarded(int a, int b) {
    assert(a && b);
    if (LIKELY(a && b)) {
        return 1;
    }
    return 0;
}
