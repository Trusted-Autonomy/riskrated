// expect: later::1 ## argument ## not A or B ## a ;; b ## ok
// expect: later::2 ## argument ## A and B ## a ;; b ## ok
package corpus

func record(v bool) {}

func later(a, b bool) {
	defer record(!a || b)
	go record(a && b)
}
