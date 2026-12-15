// expect: Plain.is::1 ## if ## A and B ## o instanceof String ;; o.hashCode() > 3 ## ok
class Plain {
    boolean is(Object o) {
        if (o instanceof String && o.hashCode() > 3) {
            return true;
        }
        return false;
    }
}
