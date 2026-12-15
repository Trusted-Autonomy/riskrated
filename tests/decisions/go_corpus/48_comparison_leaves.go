// expect: cmp::1 ## return ## (A and B) or C ## a == b ;; c != d ;; e ## ok
package corpus

func cmp(a, b, c, d, e bool) bool {
	return a == b && c != d || e
}
