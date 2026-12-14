// expect: <anonymous>::local::1 ## return ## A or B ## a ;; b ## ok
namespace {

bool local(bool a, bool b) {
    return a || b;
}

}  // namespace
