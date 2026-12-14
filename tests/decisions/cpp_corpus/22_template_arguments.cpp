// expect: (none)
template <bool B>
struct Tag {};

constexpr int N = 3;

using Both = Tag<(N > 1 && N < 5)>;
using Either = Tag<(N > 9 || N < 5)>;

int use() {
    Both b;
    Either e;
    (void)b;
    (void)e;
    return 0;
}
