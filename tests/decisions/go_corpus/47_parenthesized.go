// expect: paren::1 ## if ## A and B ## a ;; b ## ok
// expect: paren::2 ## if ## (A and B) or (C and D) ## a ;; b ;; c ;; d ## ok
package corpus

func paren(a, b, c, d bool) int {
	if ((a && b)) {
		return 1
	}
	if (a) && (b) || (c && d) {
		return 2
	}
	return 0
}
