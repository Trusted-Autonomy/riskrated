// expect: pump::1 ## other ## A and B ## a ;; b ## ok
// expect: pump::2 ## if ## A or B ## v > 0 ;; stop ## ok
package corpus

func pump(in <-chan int, out chan<- bool, a, b, stop bool) int {
	select {
	case out <- a && b:
		return 1
	case v := <-in:
		if v > 0 || stop {
			return v
		}
	default:
	}
	return 0
}
