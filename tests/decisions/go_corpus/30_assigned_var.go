// expect: viaVar::1 ## if ## A or B ## a ;; b ## ok
package corpus

func viaVar(a, b bool) int {
	var ok = a || b
	if ok {
		return 1
	}
	return 0
}
