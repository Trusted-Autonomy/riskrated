// expect: outer::inner::check::1 ## if ## A and B ## a ;; b ## ok
namespace outer::inner {

int check(int a, int b) {
    if (a && b) {
        return 1;
    }
    return 0;
}

}  // namespace outer::inner
