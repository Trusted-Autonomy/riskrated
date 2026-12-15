// expect: truth::1 ## match-guard ## A and not B ## a ;; b ## ok
package corpus

func truth(a, b, c bool) int {
	switch true {
	case a && !b:
		return 1
	case c:
		return 2
	}
	return 0
}
