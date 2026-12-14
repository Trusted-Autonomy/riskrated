// expect: bits::1 ## if ## A or B ## masked ;; mixed ## ok
// expect: bits::2 ## if ## A or B ## x > 0 ;; y > 0 ## ok
// expect: bits::bit1 ## return ## A and B ## x < 1 ;; y > 2 ## ok ## notes: bit
int bits(int x, int y, int flags) {
    int masked = flags & 0x4;
    int mixed = (flags | 1) & 3;
    if (masked || mixed) {
        return 5;
    }
    if (x > 0 || y > 0) {
        return 1;
    }
    return (x < 1) & (y > 2);
}
