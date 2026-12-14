// expect: all::1 ## return ## A ## (xs && ...) ## unanalyzable: fold expression over a parameter pack
// expect: any_of::1 ## return ## A ## (first || ... || xs) ## unanalyzable: fold expression over a parameter pack
// expect: use::1 ## return ## A and B ## all(true, false) ;; any_of(false, true) ## ok
template <typename... Ts>
bool all(Ts... xs) {
    return (xs && ...);
}

template <typename... Ts>
bool any_of(bool first, Ts... xs) {
    return (first || ... || xs);
}

bool use() { return all(true, false) && any_of(false, true); }
