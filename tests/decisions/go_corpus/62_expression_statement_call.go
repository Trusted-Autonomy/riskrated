// expect: stmt::1 ## argument ## A and B ## a ;; b ## ok
package corpus

import "fmt"

func stmt(a, b bool) {
	fmt.Println(a && b)
}
