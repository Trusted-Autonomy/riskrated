// expect: Range::contains::1 ## return ## A and B ## v >= lo ;; v <= hi ## ok
struct Range {
    int lo;
    int hi;
    bool contains(int v) const { return v >= lo && v <= hi; }
};
