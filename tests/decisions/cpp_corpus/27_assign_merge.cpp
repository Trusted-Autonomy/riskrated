// expect: ready::1 ## if ## A and B ## a ;; b ## ok
// expect: unmerged::1 ## assign ## A and B ## a ;; b ## unanalyzable: `ok` escapes
void sink(bool v);

int ready(bool a, bool b) {
    bool ok = a && b;
    if (ok) {
        return 1;
    }
    return 0;
}

void unmerged(bool a, bool b) {
    bool ok = a && b;
    sink(ok);
}
