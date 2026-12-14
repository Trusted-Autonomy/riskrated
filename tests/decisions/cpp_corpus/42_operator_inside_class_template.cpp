// expect: Vec::at::1 ## if ## A or B ## i < 0 ;; i >= n_ ## ok
template <typename T, int N>
class Vec {
public:
    T at(int i) const {
        if (i < 0 || i >= n_) {
            return T();
        }
        return data_[i];
    }

private:
    int n_ = N;
    T data_[N];
};
