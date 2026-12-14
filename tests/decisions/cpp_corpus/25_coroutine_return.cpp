// expect: co::1 ## return ## A and B ## a ;; b ## ok
#include <coroutine>

struct Task {
    struct promise_type {
        Task get_return_object() { return {}; }
        std::suspend_never initial_suspend() { return {}; }
        std::suspend_never final_suspend() noexcept { return {}; }
        void return_value(bool) {}
        void unhandled_exception() {}
    };
};

Task co(bool a, bool b) {
    co_return a && b;
}
