// expect: calls::1 ## if ## A and not B ## ok() ;; done() ## ok
package corpus

func ok() bool   { return true }
func done() bool { return false }

func calls() int {
	if ok() && !done() {
		return 1
	}
	return 0
}
