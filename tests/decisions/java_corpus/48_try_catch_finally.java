// expect: Safe.f::1 ## if ## A and B ## a ;; b ## ok
// expect: Safe.f::2 ## if ## A or B ## e == null ;; a ## ok
// expect: Safe.f::3 ## if ## A or B ## b ;; a ## ok
class Safe {
    void f(boolean a, boolean b) {
        try {
            if (a && b) {
                throw new IllegalStateException();
            }
        } catch (RuntimeException e) {
            if (e == null || a) {
                return;
            }
        } finally {
            if (b || a) {
                System.out.println();
            }
        }
    }
}
