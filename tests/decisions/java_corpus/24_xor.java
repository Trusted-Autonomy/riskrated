// expect: Xor.f::1 ## if ## A ## (a > 0) ^ (b > 0) ## unanalyzable: boolean ^
// expect: Xor.f::2 ## return ## A and B ## c ;; (a > 0) ^ (b > 0) ## unanalyzable: boolean ^
class Xor {
    boolean f(int a, int b, boolean c) {
        if ((a > 0) ^ (b > 0)) {
            return true;
        }
        return c && ((a > 0) ^ (b > 0));
    }
}
