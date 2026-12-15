// expect: leaf::1 ## other ## A and B ## a ;; b ## ok
// expect: leaf::2 ## other ## A or B ## y ;; z ## ok
package corpus

func leaf(a, b, c, x, y, z bool) int {
	if (a && b) == c {
		return 1
	}
	if x == (y || z) {
		return 2
	}
	return 0
}
