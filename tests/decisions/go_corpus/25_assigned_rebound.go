// expect: rebound::1 ## assign ## A and B ## a ;; b ## unanalyzable: re-bound between
// expect: rebound::2 ## if ## A or B ## ok ;; a ## ok
package corpus

func rebound(a, b bool) int {
	ok := a && b
	a = false
	if ok || a {
		return 1
	}
	return 0
}
