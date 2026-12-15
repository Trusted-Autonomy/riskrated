// expect: T.Has::1 ## return ## A and B ## t.ok ;; x ## ok
// expect: mv::1 ## if ## A and B ## f(true) ;; g(t, false) ## ok
package corpus

type T struct{ ok bool }

func (t T) Has(x bool) bool { return t.ok && x }

func mv(t T) int {
	f := t.Has
	g := T.Has
	if f(true) && g(t, false) {
		return 1
	}
	return 0
}
