// expect: kind::1 ## match-guard ## A and B ## a ;; b ## ok
// expect: kind::2 ## match-guard ## A or B ## c ;; d ## ok
package corpus

func kind(a, b, c, d, e bool) int {
	switch {
	case a && b:
		return 1
	case c || d:
		return 2
	case e:
		return 3
	default:
		return 0
	}
}
