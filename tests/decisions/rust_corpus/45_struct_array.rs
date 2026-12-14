// expect: build::1 ## other ## A and B ## a ;; b ## ok
// expect: build::2 ## other ## A or B ## a ;; b ## ok
pub struct Cfg {
    pub on: bool,
}

pub fn build(a: bool, b: bool) -> (Cfg, [bool; 2]) {
    let cfg = Cfg { on: a && b };
    let arr = [a || b, !a];
    (cfg, arr)
}
