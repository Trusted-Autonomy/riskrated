// expect: Guard::~Guard::1 ## if ## A or B ## a_ ;; b_ ## ok
class Guard {
public:
    Guard() = default;
    ~Guard() {
        if (a_ || b_) {
            a_ = false;
        }
    }

private:
    bool a_ = false;
    bool b_ = false;
};
