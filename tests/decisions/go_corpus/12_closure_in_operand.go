// expect: lazy::1 ## if ## A and B ## a ;; func() bool { return b || c }() ## ok
// expect: lazy::closure1 ## return ## A or B ## b ;; c ## ok
package corpus

func lazy(a, b, c bool) int {
	if a && func() bool { return b || c }() {
		return 1
	}
	return 0
}
