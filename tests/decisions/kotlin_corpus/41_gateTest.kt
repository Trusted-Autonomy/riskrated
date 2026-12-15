// expect: GateTest.both::1 ## if ## A and B ## a() ;; b() ## ok ## notes: test
annotation class Test

fun a() = true

fun b() = false

class GateTest {
    @Test
    fun both() {
        if (a() && b()) {
            println("x")
        }
    }
}
