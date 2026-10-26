use crate::{Binding, DefaultCursor};
use bald_script_expr::{Assign, eval::SymbolSection};
use bald_script_sections::Sections;
impl DefaultCursor {
    /// Built-in definitions already exist when a positional PROVIDE is reached.
    /// Keep its early absolute binding distinct from the final section-relative
    /// definition. Unconditional user assignments still run in their own order.
    pub fn provided(&self, assignment: &Assign, script: &Sections) -> Option<(u64, SymbolSection)> {
        if !assignment.provide || !script.default_overrides(b"_end") {
            return None;
        }
        Some((
            self.binding(&assignment.name, true)?.value,
            SymbolSection::Absolute,
        ))
    }
    pub(crate) fn binding(&self, name: &[u8], early: bool) -> Option<Binding> {
        Some(match name {
            b"_end" | b"end" if early => self.tail,
            b"_end" | b"end" => self.image,
            b"_edata" | b"edata" => self.file,
            b"__bss_start" => self.bss,
            b"_etext" | b"etext" | b"__etext" => self.exec,
            _ => return None,
        })
    }
}
