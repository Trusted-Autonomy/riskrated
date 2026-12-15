// expect: outer::closure1 ## if ## A and B ## a ;; b ## ok
// expect: outer::closure2 ## return ## A or B ## b ;; c ## ok
package corpus

func outer(a, b, c bool) func() func() bool {
	return func() func() bool {
		if a && b {
			return func() bool { return b || c }
		}
		return nil
	}
}
