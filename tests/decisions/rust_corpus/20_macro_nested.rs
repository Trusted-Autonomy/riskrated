// expect: nest::1 ## return ## A ## format!("{}", format!("{}", a && b)) ## unanalyzable: inside macro format!
pub fn nest(a: bool, b: bool) -> String {
    format!("{}", format!("{}", a && b))
}
