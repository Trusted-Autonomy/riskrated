// expect: <module>::1 ## assign ## A and B ## kOn ;; kOff ## unanalyzable: assigned by `=`
constexpr bool kOn = true;
constexpr bool kOff = false;

struct Cfg {
    bool both = kOn && kOff;
};
