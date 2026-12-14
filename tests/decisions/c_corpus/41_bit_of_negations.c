// expect: either::bit1 ## return ## not A or not B ## a ;; b ## ok ## notes: bit
int either(int a, int b) {
    return !a | !b;
}
