// expect: init::1 ## if ## A and B ## a ;; b ## ok
// expect: init::2 ## if ## A or B ## a ;; b ## ok
// expect: main::1 ## if ## A and B ## a ;; b ## ok
package corpus

var a, b = true, false

func init() {
	if a && b {
		a = false
	}
}

func init() {
	if a || b {
		b = true
	}
}

func main() {
	if a && b {
		a = true
	}
}
