// expect: check::1 ## expression-statement ## A ## EXPECT_TRUE(a && b) ## unanalyzable: inside macro-like call EXPECT_TRUE(...)
#define EXPECT_TRUE(x) ((void)(x))

void check(bool a, bool b) {
    EXPECT_TRUE(a && b);
}
