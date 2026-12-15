// expect: send::1 ## other ## A and B ## a ;; b ## ok
package corpus

func send(ch chan bool, a, b bool) {
	ch <- a && b
}
