// expect: multi::1 ## assign ## A and B ## a ;; b ## unanalyzable: multi-value
// expect: multi::2 ## if ## A and B ## x ;; y ## ok
package corpus

func multi(a, b, c bool) int {
	x, y := a && b, c
	if x && y {
		return 1
	}
	return 0
}
