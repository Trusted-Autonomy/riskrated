// expect: IfBasic.check::1 ## if ## A and B ## a ;; b ## ok
class IfBasic {
    int check(boolean a, boolean b) {
        if (a && b) {
            return 1;
        }
        return 0;
    }
}
