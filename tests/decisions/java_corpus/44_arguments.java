// expect: Args.f::1 ## argument ## A and B ## a ;; b ## ok
// expect: Args.f::2 ## argument ## A or B ## a ;; c ## ok
// expect: Args.f::3 ## argument ## A and B ## b ;; c ## ok
class Args {
    void f(boolean a, boolean b, boolean c) {
        StringBuilder sb = new StringBuilder();
        sb.append(a && b);
        sb.append(c ? "x" : "y");
        String s = String.valueOf(a || c);
        sb.append(s).append(new StringBuilder(String.valueOf(b && c)));
    }
}
