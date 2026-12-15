// expect: Bits.f::bit1 ## if ## A and B ## a > 0 ;; b > 0 ## ok ## notes: bit
// expect: Bits.f::1 ## return ## (A or B) and C ## a > 0 ;; b > 0 ;; c ## ok ## notes: bit
class Bits {
    boolean f(int a, int b, boolean c) {
        if (a > 0 & b > 0) {
            return true;
        }
        boolean t = (a > 0 | b > 0) && c;
        return t;
    }
}
