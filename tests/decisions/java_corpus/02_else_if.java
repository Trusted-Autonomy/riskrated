// expect: ElseIf.grade::1 ## if ## A and B ## n > 90 ;; strict ## ok
// expect: ElseIf.grade::2 ## if ## A or B ## n > 80 ;; n < 0 ## ok
class ElseIf {
    String grade(int n, boolean strict) {
        if (n > 90 && strict) {
            return "A";
        } else if (n > 80 || n < 0) {
            return "B";
        } else if (strict) {
            return "C";
        }
        return "D";
    }
}
