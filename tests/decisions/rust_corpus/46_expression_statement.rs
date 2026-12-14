// expect: side::1 ## expression-statement ## A and B ## a ;; bump(hits) ## ok
// expect: side::2 ## expression-statement ## A or B ## a ;; bump(hits) ## ok
pub fn side(a: bool, hits: &mut u32) {
    a && bump(hits);
    a || bump(hits);
}

fn bump(h: &mut u32) -> bool {
    *h += 1;
    true
}
