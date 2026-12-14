// expect: Pair::both_set::1 ## return ## not A and not B ## self.left.is_empty() ;; self.right.is_empty() ## ok
#[derive(Debug, Clone)]
pub struct Pair<'a> {
    pub left: &'a str,
    pub right: &'a str,
}

impl<'a> Pair<'a> {
    #[inline]
    #[allow(clippy::needless_bool)]
    pub fn both_set(&self) -> bool {
        !self.left.is_empty() && !self.right.is_empty()
    }
}

#[cfg(any(unix, windows))]
pub fn on_os(a: bool) -> bool {
    a
}
