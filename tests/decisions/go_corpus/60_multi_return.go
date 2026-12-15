// expect: pair::1 ## return ## A and B ## a ;; b ## ok
// expect: pair::2 ## return ## A or B ## c ;; d ## ok
package corpus

func pair(a, b, c, d bool) (bool, bool) {
	return a && b, c || d
}
