// expect: neg::1 ## if ## not (A and B) ## a ;; b ## ok
// expect: neg::2 ## if ## not A and not B ## a ;; b ## ok
// expect: neg::3 ## if ## A or B ## a ;; b ## ok
// expect: neg::4 ## if ## not A or B ## a ;; b ## ok
package corpus

func neg(a, b bool) int {
	if !a {
		return 0
	}
	if !(a && b) {
		return 1
	}
	if !a && !b {
		return 2
	}
	if !!(a || b) {
		return 3
	}
	if (!a) || b {
		return 4
	}
	return 5
}
