// expect: tagged::1 ## return ## A and B ## a ;; b ## ok ## notes: build
//go:build !rr_corpus_off

package corpus

func tagged(a, b bool) bool {
	return a && b
}
