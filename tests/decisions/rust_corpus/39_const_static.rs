// expect: <module>::1 ## assign ## A and B ## A ;; B ## unanalyzable: assigned to a const or static
// expect: <module>::2 ## assign ## A or B ## A ;; B ## unanalyzable: assigned to a const or static
pub const A: bool = true;
pub const B: bool = false;
pub const BOTH: bool = A && B;
pub static EITHER: bool = A || B;
