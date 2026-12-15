// expect: Gate.<clinit>::1 ## ternary ## A and B ## true ;; Boolean.parseBoolean("x") ## ok
enum Gate {
    OPEN(true && Boolean.parseBoolean("x") ? 1 : 2),
    SHUT(0);

    final int code;

    Gate(int code) {
        this.code = code;
    }
}
