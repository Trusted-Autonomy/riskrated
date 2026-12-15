// expect: Chain.len::1 ## if ## A and B ## o instanceof String s ;; s.length() > min ## ok ## notes: pattern
// expect: Chain.len::2 ## if ## (A and B) or C ## o instanceof Integer i ;; i > min ;; o == null ## ok ## notes: pattern
// expect: Chain.len::3 ## ternary ## (A and B) or not C ## o instanceof Long l ;; l > 0 ;; o instanceof Short ## ok ## notes: pattern
class Chain {
    int len(Object o, int min) {
        if (o instanceof String s && s.length() > min) {
            return s.length();
        } else if (o instanceof Integer i && i > min || o == null) {
            return 0;
        }
        return o instanceof Long l && l > 0 || !(o instanceof Short) ? 1 : 2;
    }
}
