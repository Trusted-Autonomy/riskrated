// expect: Fixture::test_default::1 ## return ## A and not A ## self.on ## ok
pub struct Fixture {
    pub on: bool,
}

impl Fixture {
    // vv: P2
    pub fn test_default(&self) -> bool {
        self.on && !self.on
    }
}

#[cfg(test)]
mod tests {
    // vv: P3
    #[test]
    fn nested_in_mod() {
        assert!(true);
    }
}
