// expect: (none)
int once(int a) {
    do {
        a++;
    } while (0);
    return a;
}
