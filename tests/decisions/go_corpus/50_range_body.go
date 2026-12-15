// expect: inRange::1 ## if ## A and B ## v > 0 ;; v < 10 ## ok
package corpus

func inRange(vals []int) int {
	t := 0
	for _, v := range vals {
		if v > 0 && v < 10 {
			t += v
		}
	}
	return t
}
