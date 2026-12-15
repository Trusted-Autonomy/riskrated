// expect: f::1 ## return ## A or B ## x ;; y ## ok
// expect: calls::1 ## argument ## A and B ## a ;; b ## ok
// expect: calls::2 ## argument ## A or B ## c ;; d ## ok
package corpus

func g(v bool) bool        { return v }
func f(x, y bool) bool     { return x || y }
func calls(a, b, c, d bool) bool {
	return f(g(a && b), c || d)
}
