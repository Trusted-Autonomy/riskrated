// expect: name::1 ## ternary ## A and B ## flag ;; n > 100 ## ok
fun name(n: Int, flag: Boolean): String {
    return when (n) {
        1, 2 -> "small"
        in 3..9 -> "mid"
        else -> if (flag && n > 100) "huge" else "big"
    }
}
