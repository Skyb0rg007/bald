//! Frontend-specific scope ordering while parsing one version node.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Label {
    /// No `global:` or `local:` yet; patterns are global.
    Unlabelled,
    Global,
    Local,
}
pub struct Scope {
    label: Label,
    start: usize,
}
impl Scope {
    pub fn new(start: usize) -> Self {
        Self { label: Label::Unlabelled, start }
    }
    /// Whether patterns at this point of the node are global.
    pub fn global(&self) -> bool {
        self.label != Label::Local
    }
    /// GNU ld wants the first label before any pattern, and only `global:`
    /// followed by a non-empty list may be followed by `local:`. ld.lld
    /// accepts labels anywhere.
    pub fn label(&mut self, global: bool, position: usize, lld: bool) -> Result<(), &'static str> {
        let next = if global { Label::Global } else { Label::Local };
        if !lld {
            let ordered = match self.label {
                Label::Unlabelled => position == self.start,
                Label::Global => next == Label::Local && position != self.start,
                Label::Local => false,
            };
            if !ordered {
                return Err("invalid version-script scope order");
            }
        }
        self.label = next;
        self.start = position + 2; // word and colon
        Ok(())
    }
    pub fn finish(&self, position: usize, lld: bool) -> Result<(), &'static str> {
        if !lld && self.label != Label::Unlabelled && position == self.start {
            Err("empty version-script scope")
        } else {
            Ok(())
        }
    }
}
