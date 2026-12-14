// expect: gate::1 ## return ## A and B ## a ;; b ## ok
// expect: tests::gate_true::1 ## assert ## A and not B ## gate(true, true) ;; gate(true, false) ## ok ## notes: cfg-test, test
// expect: tests::gate_pair::1 ## assign ## A or B ## gate(false, true) ;; gate(false, false) ## unanalyzable: escapes ## notes: cfg-test, test
pub fn gate(a: bool, b: bool) -> bool {
    a && b
}

#[cfg(test)]
mod tests {
    use super::*;

    // vv: row:R1, dec:src/x.rs::gate::1#v1
    #[test]
    fn gate_true() {
        assert!(gate(true, true) && !gate(true, false));
    }

    // vv: P1
    #[test]
    fn gate_pair() {
        let ok = gate(false, true) || gate(false, false);
        assert!(!ok);
    }
}
