// expect: mk::closure1 ## return ## A and B ## a ;; b ## ok
package corpus

func mk(a bool) func(bool) bool {
	return func(b bool) bool { return a && b }
}
