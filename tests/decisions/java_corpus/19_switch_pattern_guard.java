// expect: Area.kind::1 ## match-guard ## A and B ## c.r() > 10 ;; strict ## ok
// expect: Area.kind::2 ## match-guard ## A or B ## s > 5 ;; strict ## ok
interface Shape {}
record Circle(double r) implements Shape {}
record Square(double s) implements Shape {}
class Area {
    String kind(Object sh, boolean strict) {
        return switch (sh) {
            case Circle c when c.r() > 10 && strict -> "big";
            case Circle c -> "circle";
            case Square(double s) when s > 5 || strict -> "bigsq";
            case Square q -> "sq";
            default -> "none";
        };
    }
}
