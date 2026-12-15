// expect: plain::1 ## assign ## A or B ## a ;; b ## unanalyzable: assigned by `=`
package corpus

func plain(a, b bool) int {
	var ok bool
	ok = a || b
	if ok {
		return 1
	}
	return 0
}
