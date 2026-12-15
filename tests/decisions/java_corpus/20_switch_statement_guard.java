// expect: Colon.f::1 ## match-guard ## A and B ## i > n ;; i < 100 ## ok
class Colon {
    String f(Object o, int n) {
        switch (o) {
            case Integer i when i > n && i < 100:
                return "mid";
            case Integer i:
                return "int";
            default:
                return "other";
        }
    }
}
