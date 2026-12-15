// expect: loopRead::1 ## assign ## A and B ## a ;; b ## unanalyzable: read in a loop
// expect: loopCond::1 ## assign ## A and B ## a ;; b ## unanalyzable: read in a loop
package corpus

func loopRead(a, b bool, n int) int {
	ok := a && b
	t := 0
	for i := 0; i < n; i++ {
		if ok {
			t++
		}
	}
	return t
}

func loopCond(a, b bool) int {
	ok := a && b
	for ok {
		return 1
	}
	return 0
}
