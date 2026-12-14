// expect: long::1 ## return ## (A and B and C and D) or (E and F and G and H) ## a ;; b ;; c ;; d ;; e ;; f ;; g ;; h ## ok
pub fn long(a: bool, b: bool, c: bool, d: bool, e: bool, f: bool, g: bool, h: bool) -> bool {
    a && b && c && d || e && f && g && h
}
