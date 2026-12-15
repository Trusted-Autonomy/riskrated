// expect: captured::1 ## assign ## A and B ## a ;; b ## unanalyzable: func literal
package corpus

func captured(a, b bool) bool {
	ok := a && b
	f := func() bool { return ok }
	return f()
}
