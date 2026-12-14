// expect: twice::1 ## assign ## A and B ## a ;; b ## unanalyzable: `ok` is bound 2 times
// expect: reads::1 ## assign ## A and B ## a ;; b ## unanalyzable: `ok` is read 2 times
// expect: escapes::1 ## assign ## A and B ## a ;; b ## unanalyzable: `ok` escapes
// expect: target::1 ## assign ## A and B ## a ;; b ## unanalyzable: assigned by `=`
// expect: unused::1 ## assign ## A and B ## a ;; b ## unanalyzable: `ok` is never read
void sink(int v);

int twice(int a, int b) {
    int ok = a && b;
    ok = 0;
    if (ok) {
        return 1;
    }
    return 0;
}

int reads(int a, int b) {
    int ok = a && b;
    if (ok) {
        return 1;
    }
    return ok ? 2 : 3;
}

void escapes(int a, int b) {
    int ok = a && b;
    sink(ok);
}

int target(int a, int b) {
    int ok;
    ok = a && b;
    return ok;
}

void unused(int a, int b) {
    int ok = a && b;
    (void)a;
}
