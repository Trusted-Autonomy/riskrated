// expect: total::1 ## if ## A and B ## v > 0 ;; v < 100 ## ok
#include <vector>

int total(const std::vector<int> &xs) {
    int sum = 0;
    for (int v : xs) {
        if (v > 0 && v < 100) {
            sum += v;
        }
    }
    return sum;
}
