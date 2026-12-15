// expect: dm::1 ## return ## not (A or B) ## a ;; b ## ok
// expect: dm::2 ## return ## not A and not B ## a ;; b ## ok
// expect: dm::3 ## return ## not A or not B ## a ;; b ## ok
// expect: dm::4 ## return ## not (A and B) ## a ;; b ## ok
package corpus

func dm(a, b bool) (bool, bool, bool, bool) {
	return !(a || b), !a && !b, !a || !b, !(a && b)
}
