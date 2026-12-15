// expect: viaLeaf::1 ## if ## (A and B) or C ## a ;; b ;; c ## ok
package corpus

func viaLeaf(a, b, c bool) int {
	ok := a && b
	if ok || c {
		return 1
	}
	return 0
}
