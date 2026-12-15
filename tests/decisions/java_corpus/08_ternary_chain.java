// expect: Chain.pick::1 ## ternary ## A and B ## b ;; c ## ok
class Chain {
    int pick(boolean a, boolean b, boolean c) {
        return a ? 1 : b && c ? 2 : 3;
    }
}
