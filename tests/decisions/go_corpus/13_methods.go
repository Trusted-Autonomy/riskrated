// expect: Box.Both::1 ## return ## A and B ## b.ok ;; x ## ok
// expect: Box.Either::1 ## return ## A or B ## b.ok ;; x ## ok
// expect: Box.Nameless::1 ## return ## A and B ## a ;; b ## ok
package corpus

type Box struct {
	n  int
	ok bool
}

func (b *Box) Both(x bool) bool { return b.ok && x }

func (b Box) Either(x bool) bool { return b.ok || x }

func (Box) Nameless(a, b bool) bool { return a && b }
