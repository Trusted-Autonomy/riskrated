// expect: need::closure1 ## other ## A and B ## x != null ;; y ## unanalyzable: contract
// expect: need::1 ## return ## A and B ## x != null ;; y ## ok
import kotlin.contracts.ExperimentalContracts
import kotlin.contracts.contract

@OptIn(ExperimentalContracts::class)
fun need(x: Any?, y: Boolean): Boolean {
    contract {
        returns(true) implies (x != null && y)
    }
    return x != null && y
}
