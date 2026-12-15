// expect: Boxed.f::1 ## return ## A and B ## flag ;; y ## ok
class Boxed {
    boolean f(Boolean flag, boolean y) {
        return flag && y;
    }
}
