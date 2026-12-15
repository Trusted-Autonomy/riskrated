// expect: scan::1 ## while ## A and not B ## i < n ;; done ## ok
package corpus

func scan(n int, done bool) int {
	i := 0
	for i < n && !done {
		i++
	}
	return i
}
