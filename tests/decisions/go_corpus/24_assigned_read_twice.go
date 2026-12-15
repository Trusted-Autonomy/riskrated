// expect: twice::1 ## assign ## A and B ## a ;; b ## unanalyzable: read 2 times
package corpus

func twice(a, b bool) int {
	ok := a && b
	if ok {
		return 1
	}
	if !ok {
		return 2
	}
	return 0
}
