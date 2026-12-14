// expect: (none)
// `&` / `|` count only when both operands are boolean-valued by syntax alone.
pub fn not_logic(x: Option<u8>, y: Option<u8>, n: u32, m: u32) -> u32 {
    let both = x.is_some() & y.is_some();
    let bits = n & m | 1;
    if both { bits } else { n | m }
}
