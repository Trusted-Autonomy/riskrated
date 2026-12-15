// expect: Guard.empty::1 ## if ## not A or B ## o instanceof String s ;; s.isEmpty() ## ok ## notes: pattern
class Guard {
    boolean empty(Object o) {
        if (!(o instanceof String s) || s.isEmpty()) {
            return true;
        }
        return false;
    }
}
