// expect: Retry.run::1 ## do-while ## A or B ## n > 0 ;; go ## ok
class Retry {
    int run(int n, boolean go) {
        int tries = 0;
        do {
            tries++;
            n--;
        } while (n > 0 || go);
        return tries;
    }
}
