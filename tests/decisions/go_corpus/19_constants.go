// expect: <module>::1 ## assign ## A and B ## true ;; false ## unanalyzable: assigned to a constant
// expect: <module>::2 ## assign ## A and B ## p ;; q ## unanalyzable: assigned at package level
// expect: gate::1 ## if ## A and B ## debug ;; x ## ok
// expect: gate::2 ## if ## A or B ## true ;; x ## ok
package corpus

const debug = false

const both = true && false

var (
	p = true
	q = false
)

var pq = p && q

func gate(x bool) int {
	if debug && x {
		return 1
	}
	if true || x {
		return 2
	}
	return 0
}
