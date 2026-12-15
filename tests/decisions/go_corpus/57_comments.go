// expect: noted::1 ## if ## A and B ## a ;; b ## ok
package corpus

func noted(a, b bool) int {
	if a /* first */ && // trailing
		b {
		return 1
	}
	// if x && y { in a comment }
	return 0
}
