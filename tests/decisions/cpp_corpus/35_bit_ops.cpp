// expect: bits::bit1 ## return ## A and B ## x < 1 ;; y > 2 ## ok ## notes: bit
int bits(int x, int y, unsigned flags) {
    unsigned masked = flags & 0x4u;
    unsigned either = flags | 1u;
    (void)masked;
    (void)either;
    return (x < 1) & (y > 2);
}
