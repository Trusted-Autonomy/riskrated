// expect: Yield.f::1 ## ternary ## A and B ## a ;; b ## ok
class Yield {
    int f(int k, boolean a, boolean b) {
        return switch (k) {
            case 1 -> {
                boolean z = a && b;
                yield z ? 1 : 2;
            }
            default -> 0;
        };
    }
}
