// expect: shadow::1 ## assign ## A and B ## a ;; b ## unanalyzable: bound 2 times
package corpus

func shadow(a, b, c bool) int {
	ok := a && b
	if c {
		ok := !c
		_ = ok
	}
	if ok {
		return 1
	}
	return 0
}
