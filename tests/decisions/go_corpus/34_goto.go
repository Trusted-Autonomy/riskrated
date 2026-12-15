// expect: jump::1 ## assign ## A and B ## a ;; b ## unanalyzable: uses goto
package corpus

func jump(a, b bool) int {
	ok := a && b
	if ok {
		return 1
	}
	goto end
end:
	return 0
}
