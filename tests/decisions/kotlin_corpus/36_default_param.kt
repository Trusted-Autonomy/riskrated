// expect: load::1 ## other ## A or B ## path.isEmpty() ;; path == "-" ## ok
fun load(path: String, strict: Boolean = path.isEmpty() || path == "-"): Boolean {
    return strict
}
