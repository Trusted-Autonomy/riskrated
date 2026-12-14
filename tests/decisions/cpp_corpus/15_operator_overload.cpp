// expect: Flag::operator&&::1 ## return ## A and B ## v ;; o.v ## ok ## notes: overload
// expect: Flag::operator!::1 ## return ## A or B ## v ;; true ## ok ## notes: overload
// expect: use::1 ## if ## A and B ## a ;; b ## ok ## notes: overload
struct Flag {
    bool v;
    bool operator&&(const Flag &o) const { return v && o.v; }
    bool operator!() const { return v || true; }
};

int use(bool a, bool b) {
    if (a && b) {
        return 1;
    }
    return 0;
}
