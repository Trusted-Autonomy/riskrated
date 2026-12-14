// expect: call::1 ## argument ## A and B ## a ;; b ## ok
void take(bool v);

void call(bool a, bool b) {
    take(a && b);
}
