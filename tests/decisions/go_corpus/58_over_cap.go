// expect: wide::1 ## return ## A and B and C and D and E and F and G and H and I and J and K and L and M ## a ;; b ;; c ;; d ;; e ;; f ;; g ;; h ;; i ;; j ;; k ;; l ;; m ## unanalyzable: 13 conditions exceed
package corpus

func wide(a, b, c, d, e, f, g, h, i, j, k, l, m bool) bool {
	return a && b && c && d && e && f && g && h && i && j && k && l && m
}
