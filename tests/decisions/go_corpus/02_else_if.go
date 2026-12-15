// expect: grade::1 ## if ## A and B ## x > 90 ;; ok ## ok
// expect: grade::2 ## if ## A or B ## x > 50 ;; vip ## ok
package corpus

func grade(x int, ok, vip bool) string {
	if x > 90 && ok {
		return "a"
	} else if x > 50 || vip {
		return "b"
	} else {
		return "c"
	}
}
