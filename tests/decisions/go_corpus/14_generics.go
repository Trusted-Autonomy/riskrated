// expect: Pick::1 ## if ## A and B ## ok ;; a == b ## ok
// expect: Pair.Has::1 ## return ## A and B ## ok ;; p.k == k ## ok
package corpus

func Pick[T comparable](a, b T, ok bool) T {
	if ok && a == b {
		return a
	}
	return b
}

type Pair[K comparable, V any] struct {
	k K
	v V
}

func (p *Pair[K, V]) Has(k K, ok bool) bool {
	return ok && p.k == k
}
