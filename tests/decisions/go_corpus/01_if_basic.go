// expect: gate::1 ## if ## A and B ## a ;; b ## ok
package corpus

func gate(a, b bool) int {
	if a && b {
		return 1
	}
	return 0
}
