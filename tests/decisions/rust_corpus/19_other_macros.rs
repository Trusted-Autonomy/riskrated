// expect: show::1 ## expression-statement ## A ## println!("{}", a && b) ## unanalyzable: inside macro println!
// expect: show::2 ## assign ## A ## format!("{}", n > 1 || a) ## unanalyzable: inside macro format!
pub fn show(a: bool, b: bool, n: i32) -> String {
    println!("{}", a && b);
    let s = format!("{}", n > 1 || a);
    let _v = vec![a, b];
    note(a, b);
    s
}

fn note(_a: bool, _b: bool) {}
