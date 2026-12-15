// expect: denied::1 ## if ## not (A and B) ## a ;; b ## ok
package corpus

func denied(a, b bool) int {
	ok := a && b
	if !ok {
		return 1
	}
	return 0
}
