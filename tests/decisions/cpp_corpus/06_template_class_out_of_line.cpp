// expect: Box::ok::1 ## return ## A and B ## v_ ;; limit > 0 ## ok
template <typename T>
class Box {
public:
    bool ok(int limit) const;

private:
    bool v_ = false;
};

template <typename T>
bool Box<T>::ok(int limit) const {
    return v_ && limit > 0;
}
