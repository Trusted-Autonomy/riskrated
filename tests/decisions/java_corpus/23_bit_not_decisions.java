// expect: (none)
class NotBits {
    int f(int flags, int mask, boolean x, boolean y, java.util.List<String> l) {
        int a = flags & mask;
        int b = flags | 1;
        boolean z = x & y;
        boolean w = l.isEmpty() | l.contains("x");
        return a + b + (z ? 1 : 0) + (w ? 1 : 0);
    }
}
