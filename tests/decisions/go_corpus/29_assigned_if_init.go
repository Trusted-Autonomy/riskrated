// expect: initIf::1 ## if ## A and B ## a ;; b ## ok
// expect: initUse::1 ## assign ## A or B ## a ;; b ## unanalyzable: escapes
package corpus

func initIf(a, b bool) int {
	if ok := a && b; ok {
		return 1
	}
	return 0
}

func initUse(a, b bool) int {
	if ok := a || b; a {
		_ = ok
		return 1
	}
	return 0
}
