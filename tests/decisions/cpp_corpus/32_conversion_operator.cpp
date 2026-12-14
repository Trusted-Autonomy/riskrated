// expect: Wrap::operator bool::1 ## return ## A and B ## a ;; b ## ok
struct Wrap {
    bool a;
    bool b;
    explicit operator bool() const { return a && b; }
};
