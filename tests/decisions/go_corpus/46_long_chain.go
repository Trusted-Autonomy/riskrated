// expect: chain::1 ## return ## (A and B and C and D and E) or F ## a ;; b ;; c ;; d ;; e ;; f ## ok
// expect: chain::2 ## return ## A or (B and C) ## a ;; b ;; c ## ok
package corpus

func chain(a, b, c, d, e, f bool) (bool, bool) {
	return a && b && c && d && e || f, a || b && c
}
