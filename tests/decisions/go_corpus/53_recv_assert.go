// expect: recv::1 ## if ## A and B ## ok ;; v > 0 ## ok
// expect: recv::2 ## if ## A and B ## ok ;; s != "" ## ok
package corpus

func recv(ch chan int, x any) int {
	if v, ok := <-ch; ok && v > 0 {
		return v
	}
	if s, ok := x.(string); ok && s != "" {
		return len(s)
	}
	return 0
}
