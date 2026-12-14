// expect: outer::closure1 ## return ## A or B ## c ;; d ## ok
// expect: outer::closure2 ## return ## A and B and C ## a ;; b ;; g() ## ok
bool outer(bool a, bool b, bool c, bool d) {
    auto f = [=]() {
        auto g = [=]() { return c || d; };
        return a && b && g();
    };
    return f();
}
