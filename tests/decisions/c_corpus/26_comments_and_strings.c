// expect: text::1 ## if ## A and B ## a ;; b ## ok
#include <string.h>

/* if (a && b || c) is only a comment */
int text(int a, int b, const char *s) {
    // return a && b;
    const char *msg = "a && b || c";
    char amp = '&';
    if (a /* && hidden */ && b) {
        return (int)strlen(msg) + (s != 0) + amp;
    }
    return 0;
}
