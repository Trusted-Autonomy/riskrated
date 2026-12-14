// expect: (none)
// `&&x` (a reference) and `|| 1` (a closure) inside macros are not binary operators.
pub fn refs(x: &i32) -> String {
    let a = format!("{}", &&x);
    let b = format!("{}", (|| 1)());
    a + &b
}
