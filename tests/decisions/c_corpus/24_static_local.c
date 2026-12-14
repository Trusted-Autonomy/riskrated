// expect: <module>::1 ## assign ## A and B ## A ;; B ## unanalyzable: assigned to `K` at file or namespace level
// expect: once::1 ## assign ## A and B ## A ;; B ## unanalyzable: `ok` has static storage
// expect: once::2 ## assign ## A and B ## ok ;; b ## unanalyzable: assigned by `=`
enum { A = 1, B = 2 };

static const int K = A && B;

int once(int b) {
    static int ok = A && B;
    ok = ok && b;
    return K + ok;
}
