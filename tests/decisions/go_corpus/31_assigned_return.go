// expect: viaReturn::1 ## return ## A and B ## a ;; b ## ok
package corpus

func viaReturn(a, b bool) bool {
	ok := a && b
	return ok
}
