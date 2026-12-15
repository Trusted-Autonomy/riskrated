// expect: merged::1 ## if ## (A and B) or C ## a ;; b ;; c ## ok
package corpus

func merged(a, b, c bool) int {
	ok := a && b || c
	if ok {
		return 1
	}
	return 0
}
