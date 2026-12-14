// expect: grade::1 ## if ## A or B ## s >= 90 ;; bonus ## ok
// expect: grade::2 ## if ## A and not B ## s >= 80 ;; late ## ok
pub fn grade(s: u32, late: bool, bonus: bool) -> u32 {
    let mut g = 0;
    if s >= 90 || bonus {
        g = 4;
    } else if s >= 80 && !late {
        g = 3;
    } else if s >= 70 {
        g = 2;
    }
    g
}
