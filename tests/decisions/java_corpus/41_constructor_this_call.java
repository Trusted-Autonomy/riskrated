// expect: Ctor.<init>::1 ## ternary ## A and B ## a ;; b ## ok
class Ctor {
    final int v;

    Ctor(int v) {
        this.v = v;
    }

    Ctor(boolean a, boolean b) {
        this(a && b ? 1 : 2);
    }
}
