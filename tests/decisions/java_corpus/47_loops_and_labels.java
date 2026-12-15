// expect: Loops.f::1 ## if ## A or B ## s.isEmpty() ;; skip ## ok
// expect: Loops.f::2 ## while ## A and B ## a ;; b ## ok
class Loops {
    int f(java.util.List<String> xs, boolean skip, boolean a, boolean b) {
        int n = 0;
        for (String s : xs) {
            if (s.isEmpty() || skip) {
                continue;
            }
            n++;
        }
        outer:
        while (a && b) {
            break outer;
        }
        return n;
    }
}
