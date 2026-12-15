// expect: count::1 ## while ## A and B ## i < n ;; ok ## ok
package corpus

func count(n int, ok bool) int {
	t := 0
	for i := 0; i < n && ok; i++ {
		t += i
	}
	return t
}
