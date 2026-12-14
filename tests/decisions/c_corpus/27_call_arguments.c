// expect: args::1 ## argument ## A and B ## a ;; b ## ok
// expect: args::2 ## expression-statement ## A and B ## a ;; run() ## ok
int run(void);
void take(int v);

void args(int a, int b) {
    take(a && b);
    a && run();
}
