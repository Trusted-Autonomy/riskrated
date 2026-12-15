// expect: Arr.make::1 ## ternary ## A and B ## a ;; b ## ok
class Arr {
    int[] make(boolean a, boolean b) {
        int[] x = new int[a && b ? 1 : 2];
        return x;
    }
}
