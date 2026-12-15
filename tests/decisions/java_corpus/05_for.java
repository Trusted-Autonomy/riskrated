// expect: Sum.upTo::1 ## for ## A and B ## i < n ;; ok ## ok
// expect: Sum.pairs::1 ## for ## A and B ## i < j ;; ok ## ok
class Sum {
    int upTo(int n, boolean ok) {
        int s = 0;
        for (int i = 0; i < n && ok; i++) {
            s += i;
        }
        return s;
    }

    int pairs(int n, boolean ok) {
        int s = 0;
        for (int i = 0, j = n; i < j && ok; i++, j--) {
            s += i;
        }
        return s;
    }
}
