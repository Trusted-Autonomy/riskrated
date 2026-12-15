// expect: chain::1 ## if ## A and B ## a ;; b ## ok
// expect: chain::2 ## if ## A or B ## c ;; d ## ok
// expect: chain::3 ## if ## not A and not B ## a ;; c ## ok
package corpus

func chain(a, b, c, d bool) int {
	if a && b {
		return 1
	} else if c || d {
		return 2
	} else if !a && !c {
		return 3
	} else {
		return 4
	}
}
