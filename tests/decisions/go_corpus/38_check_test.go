// expect: TestGate::1 ## if ## A and B ## got != want ;; a ## ok ## notes: test
package corpus

import "testing"

func TestGate(t *testing.T) {
	got, want, a := 1, 2, true
	if got != want && a {
		t.Fatal("differs")
	}
}
