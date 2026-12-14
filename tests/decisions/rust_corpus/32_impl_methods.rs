// expect: Gate::can_pass::1 ## return ## A and (not B or C) ## self.open ;; self.locked ;; vip ## ok
// expect: Gate::toggle::1 ## if ## A and not B ## self.locked ;; force ## ok
pub struct Gate {
    open: bool,
    locked: bool,
}

impl Gate {
    pub fn can_pass(&self, vip: bool) -> bool {
        self.open && (!self.locked || vip)
    }

    pub fn toggle(&mut self, force: bool) {
        if self.locked && !force {
            return;
        }
        self.open = !self.open;
    }
}
