// expect: drain::1 ## while ## not A and B ## v ;; n < max ## ok
int drain(int v, int n, int max) {
    while (!v && n < max) {
        n++;
    }
    return n;
}
