//! Frontend-specific scope ordering while parsing one version node.
#[derive(Default)]
pub struct Scope {
    // 0: empty node, 1: unscoped list, 2: global list, 3: local list.
    state: u8,
    items: bool,
}
impl Scope {
    pub fn label(&mut self, global: bool, lld: bool) -> Result<(), &'static str> {
        let next = if global { 2 } else { 3 };
        if !lld && self.state != 0 && (self.state != 2 || next != 3 || !self.items) {
            return Err("invalid version-script scope order");
        }
        self.state = next;
        self.items = false;
        Ok(())
    }
    #[inline]
    pub fn item(&mut self) {
        self.state = self.state.max(1);
        self.items = true;
    }
    pub fn finish(&self, lld: bool) -> Result<(), &'static str> {
        if !lld && self.state >= 2 && !self.items {
            Err("empty version-script scope")
        } else {
            Ok(())
        }
    }
}
