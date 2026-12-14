// expect: <module>::1 ## other ## A ## macro_rules! both { ($a:expr, $b:expr) => { $a && $b }; } ## unanalyzable: inside macro_rules! both
macro_rules! both {
    ($a:expr, $b:expr) => {
        $a && $b
    };
}

pub fn use_it(a: bool, b: bool) -> bool {
    both!(a, b)
}
