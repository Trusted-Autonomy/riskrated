// expect: wide::1 ## return ## A and B and C and D and E and F and G and H and I and J and K and L and M ## c0 ;; c1 ;; c2 ;; c3 ;; c4 ;; c5 ;; c6 ;; c7 ;; c8 ;; c9 ;; c10 ;; c11 ;; c12 ## unanalyzable: 13 conditions exceed
int wide(int c0, int c1, int c2, int c3, int c4, int c5, int c6,
         int c7, int c8, int c9, int c10, int c11, int c12) {
    return c0 && c1 && c2 && c3 && c4 && c5 && c6 && c7 && c8 && c9 && c10 && c11 && c12;
}
