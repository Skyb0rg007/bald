//! Link-aware completion of pre-placement assignment diagnostics.
use bald_layout_script_state::{ObjSym, PassInputs};
struct Inputs<'a>(&'a PassInputs<'a>);
impl bald_script_early::Inputs for Inputs<'_> {
    fn symbol(&self, name: &str, body: bool) -> Option<u64> {
        match *self.0.layout.object_symbols.get(name.as_bytes())? {
            ObjSym::Abs(value) | ObjSym::Undefined(value) => Some(value),
            ObjSym::Sec { val, .. } | ObjSym::Common { val, .. } if self.0.lld || body => Some(val),
            ObjSym::Output(_) if self.0.lld || body => Some(0),
            _ => None,
        }
    }
    fn defined(&self, name: &str) -> bool {
        self.0.layout.object_symbols.contains_key(name.as_bytes())
    }
    fn max_page_size(&self) -> u64 {
        self.0.layout.page
    }
    fn common_page_size(&self) -> u64 {
        self.0.layout.sections.common_page_size()
    }
}
pub fn check(inputs: &PassInputs<'_>) -> bald_error::Result<()> {
    if !inputs.layout.sections.check_assignment_arithmetic {
        return Ok(());
    }
    bald_script_early::check(
        inputs.layout.sections,
        inputs.lld,
        &|assignment| !inputs.unused_provide(assignment),
        Some(&Inputs(inputs)),
    )
    .map_err(|error| bald_error::message(bald_error::ErrorKind::MalformedInput, error.to_string()))
}
