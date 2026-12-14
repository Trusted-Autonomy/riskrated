// expect: <module>::1 ## other ## A and B ## kOn ;; kOff ## ok
constexpr bool kOn = true;
constexpr bool kOff = false;

int gap(bool both = kOn && kOff) {
    return both ? 1 : 0;
}
