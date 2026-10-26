//! Frontend-specific scope ordering while parsing one version node.
pub struct Scope {
    // 0: no label, 2: global list, 3: local list.
    state: u8,
    start: usize,
}
impl Scope {
    pub fn new(start: usize) -> Self {
        Self { state: 0, start }
    }
    pub fn label(&mut self, global: bool, position: usize, lld: bool) -> Result<(), &'static str> {
        if lld {
            return Ok(());
        }
        let next = if global { 2 } else { 3 };
        if self.state == 0 && position != self.start
            || self.state != 0 && (self.state != 2 || next != 3 || position == self.start)
        {
            return Err("invalid version-script scope order");
        }
        self.state = next;
        self.start = position + 2; // word and colon
        Ok(())
    }
    pub fn finish(&self, position: usize, lld: bool) -> Result<(), &'static str> {
        if !lld && self.state != 0 && position == self.start {
            Err("empty version-script scope")
        } else {
            Ok(())
        }
    }
}
