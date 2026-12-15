// expect: pick::1 ## match-guard ## A or B ## a ;; b ## ok ## notes: case-list
// expect: pick::2 ## match-guard ## (A and B) or C ## a ;; b ;; c ## ok ## notes: case-list
package corpus

func pick(a, b, c bool) int {
	switch {
	case a, b:
		return 1
	case a && b, c:
		return 2
	}
	return 0
}
