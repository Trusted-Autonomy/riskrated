// expect: List.Empty::1 ## return ## A or B ## l.head == nil ;; l.n == 0 ## ok
package corpus

type List[T any] struct {
	head *T
	n    int
}

func (l *List[T]) Empty() bool {
	return l.head == nil || l.n == 0
}
