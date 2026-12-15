// expect: probe::1 ## match-guard ## A and B ## x > 1 ;; ok ## ok
package corpus

func f() int { return 1 }

func probe(ok bool) int {
	switch x := f(); {
	case x > 1 && ok:
		return 1
	}
	return 0
}
