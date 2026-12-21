// expect: Const.f::1 ## if ## A ## x ## ok
// expect: Const.f::2 ## while ## A ## flag ## ok
// expect: Const.f::3 ## if ## A ## x ## ok
// expect: Const.f::4 ## if ## A and B ## DEBUG ;; x ## ok
class Const {
    static final boolean DEBUG = false;

    int f(boolean x, boolean flag) {
        int n = 0;
        if (true && x) {
            n++;
        }
        while (true && flag) {
            n++;
            flag = n < 3;
        }
        if (false || x) {
            n--;
        }
        if (DEBUG && x) {
            n = 0;
        }
        return n;
    }
}
