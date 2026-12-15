// expect: Local.f.Helper.both::1 ## return ## A and B ## a ;; b ## ok
// expect: Local.f::1 ## return ## A or B ## new Helper().both() ;; a ## ok
class Local {
    boolean f(boolean a, boolean b) {
        class Helper {
            boolean both() {
                return a && b;
            }
        }
        return new Helper().both() || a;
    }
}
