// expect: lit::1 ## other ## A and B ## a ;; b ## ok
package corpus

type Opt struct{ Flag bool }

func lit(a, b bool) Opt {
	return Opt{Flag: a && b}
}
