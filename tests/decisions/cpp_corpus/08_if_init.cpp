// expect: lookup::1 ## if ## A and B ## p ;; *p > 0 ## ok
int *find(int key);

int lookup(int key) {
    if (int *p = find(key); p && *p > 0) {
        return *p;
    }
    return 0;
}
