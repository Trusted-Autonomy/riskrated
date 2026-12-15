// expect: spawn::closure1 ## if ## A and B ## a ;; b ## ok
// expect: spawn::closure2 ## if ## A and B ## r != nil ;; a ## ok
package corpus

func spawn(a, b bool) {
	go func() {
		if a && b {
			return
		}
	}()
	defer func() {
		if r := recover(); r != nil && a {
			return
		}
	}()
}
