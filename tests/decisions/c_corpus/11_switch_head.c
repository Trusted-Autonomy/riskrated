// expect: sw::1 ## switch ## A and B ## a ;; b ## ok
int sw(int a, int b) {
    switch (a && b) {
    case 0:
        return 10;
    case 1:
        return 11;
    default:
        return 12;
    }
}
