// expect: kindOf::1 ## if ## A and B ## v > 1 ;; ok ## ok
package corpus

func kindOf(x any, ok bool) int {
	switch v := x.(type) {
	case int:
		if v > 1 && ok {
			return v
		}
	case string:
		return len(v)
	}
	return 0
}
