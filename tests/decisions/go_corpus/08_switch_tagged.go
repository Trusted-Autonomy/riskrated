// expect: tagged::1 ## other ## A and B ## a ;; b ## ok
package corpus

func tagged(want, a, b bool, n int) int {
	switch want {
	case a && b:
		return 1
	}
	switch n {
	case 1, 2:
		return 2
	}
	return 0
}
