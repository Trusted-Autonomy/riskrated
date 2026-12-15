// expect: drain::1 ## while ## A and B ## v.isNotEmpty() ;; sum < limit ## ok
fun drain(v: MutableList<Int>, limit: Int): Int {
    var sum = 0
    while (v.isNotEmpty() && sum < limit) {
        sum += v.removeAt(0)
    }
    return sum
}
