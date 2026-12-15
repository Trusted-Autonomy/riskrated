// expect: (none)
fun orDefault(a: String?, b: String?): String {
    return a ?: b ?: "none"
}
