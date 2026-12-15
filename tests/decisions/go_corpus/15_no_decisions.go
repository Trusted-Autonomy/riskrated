// expect: (none)
package corpus

type Number interface {
	~int | ~int64 | ~float64
}

func sum[T Number](xs []T) T {
	var t T
	for _, x := range xs {
		t += x
	}
	return t
}

func bits(x, y uint8, ok bool) uint8 {
	if ok {
		return x&y | x
	}
	if !ok {
		return x ^ y
	}
	flag := !ok
	_ = flag
	return 0
}
