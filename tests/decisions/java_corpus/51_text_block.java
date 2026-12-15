// expect: Txt.f::1 ## return ## A or B ## s.contains("a && b") ;; t ## ok
class Txt {
    boolean f(String s, boolean t) {
        String doc = """
            if (a && b) { c || d }
            """;
        return s.contains("a && b") || t;
    }
}
