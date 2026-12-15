// expect: forms::1 ## return ## A and B ## a ;; b ## ok
// expect: forms::2 ## return ## A or B ## c ;; d ## ok
// expect: forms::3 ## assign ## A and B ## a ;; b ## unanalyzable: escapes
// expect: forms::4 ## argument ## A or B ## c ;; d ## ok
package corpus

func use(v bool) {}

func forms(a, b, c, d bool) (bool, bool) {
	if a {
		return a && b, c || d
	}
	ok := a && b
	var sink bool
	sink = ok
	use(c || d)
	return sink, sink
}
