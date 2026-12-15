// expect: named::1 ## assign ## A and B ## a ;; b ## unanalyzable: assigned by `=`
package corpus

func named(a, b bool) (ok bool) {
	ok = a && b
	return
}
