// expect: rep::1 ## if ## (A and B) or (A and C) ## a ;; b ;; c ## ok
// expect: rep::2 ## if ## A and A ## n > 0 ## ok
// expect: rep::3 ## if ## (A and B) or (not A and C) ## a ;; b ;; c ## ok
package corpus

func rep(a, b, c bool, n int) int {
	if a && b || a && c {
		return 1
	}
	if n > 0 && n > 0 {
		return 2
	}
	if a && b || !a && c {
		return 3
	}
	return 0
}
