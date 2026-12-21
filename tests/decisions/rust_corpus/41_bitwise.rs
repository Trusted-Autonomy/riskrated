// expect: bits::bit1 ## if ## A and B ## a > 0 ;; b > 0 ## ok ## notes: bit
// expect: bits::bit2 ## if ## A or not B or C ## a < 0 ;; b < 0 ;; true ## unanalyzable: constant after folding literal operand(s) ## notes: bit
pub fn bits(a: i32, b: i32, flags: u32) -> u32 {
    let m = flags & 0xff;
    if (a > 0) & (b > 0) {
        return m;
    }
    if (a < 0) | !(b < 0) | true {
        return 1;
    }
    0
}
