// expect: (none)
int none(int a, int b, int flags) {
    if (a) {
        return 1;
    }
    while (b < 3) {
        b++;
    }
    switch (flags) {
    case 1:
        return 2;
    default:
        break;
    }
    int bits = flags & 0x4;
    return a ? b : bits;
}
