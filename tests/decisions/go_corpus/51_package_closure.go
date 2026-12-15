// expect: <module>::closure1 ## return ## A and B ## a ;; b ## ok
// expect: <module>::closure2 ## if ## A or B ## a ;; b ## ok
package corpus

var check = func(a, b bool) bool { return a && b }

var run = func(a, b bool) int {
	if a || b {
		return 1
	}
	return 0
}
