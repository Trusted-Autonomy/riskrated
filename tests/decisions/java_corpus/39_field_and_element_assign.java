// expect: Store.set::1 ## assign ## A and B ## a ;; b ## unanalyzable: assigned by `=`
// expect: Store.set::2 ## assign ## A or B ## a ;; b ## unanalyzable: assigned by `=`
class Store {
    boolean ready;
    boolean[] flags = new boolean[2];

    void set(boolean a, boolean b) {
        this.ready = a && b;
        flags[0] = a || b;
    }
}
