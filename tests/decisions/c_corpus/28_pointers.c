// expect: deref::1 ## if ## A and B ## p ;; p->x > 0 ## ok
// expect: deref::2 ## while ## A and B ## q ;; *q != 0 ## ok
struct node {
    int x;
};

int deref(struct node *p, const char *q) {
    int n = 0;
    if (p && p->x > 0) {
        n++;
    }
    while (q && *q != 0) {
        q++;
        n++;
    }
    return n;
}
