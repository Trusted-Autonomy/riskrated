// expect: Leaves.range::1 ## return ## (A and B) or C ## n >= 0 ;; n <= 10 ;; n == 99 ## ok
// expect: Leaves.present::1 ## return ## A and not B ## name != null ;; name.isEmpty() ## ok
class Leaves {
    boolean range(int n) {
        return n >= 0 && n <= 10 || n == 99;
    }

    boolean present(String name) {
        return name != null && !name.isEmpty();
    }
}
