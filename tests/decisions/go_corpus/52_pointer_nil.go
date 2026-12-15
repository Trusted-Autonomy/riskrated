// expect: deref::1 ## if ## A and B ## p != nil ;; *p > 0 ## ok
package corpus

func deref(p *int) int {
	if p != nil && *p > 0 {
		return *p
	}
	return 0
}
