// expect: Svc::run::1 ## if ## A and B ## a ;; b ## ok
struct Svc {
    int run(bool a, bool b);
};

int Svc::run(bool a, bool b) {
    if (a && b) {
        return 1;
    }
    return 0;
}
