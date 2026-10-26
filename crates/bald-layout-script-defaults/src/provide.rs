use crate::{Binding, DefaultCursor};
use bald_layout_script_state::{ObjSym, PassInputs};
use bald_script_expr::{Assign, eval::SymbolSection};
use bald_script_sections::Sections;
use rustc_hash::FxHashMap;
/// Values established by the default script before appended assignments run.
pub fn initial(
    inputs: &PassInputs<'_>,
    cursor: Option<&DefaultCursor>,
) -> (FxHashMap<Vec<u8>, u64>, FxHashMap<Vec<u8>, SymbolSection>) {
    let mut values = FxHashMap::default();
    let mut sections = FxHashMap::default();
    let script = inputs.layout.sections;
    if let Some(cursor) = cursor.filter(|_| script.default_overrides(b"_end")) {
        let value_refs = script.value_refs();
        let demanded = |name: &[u8]| {
            value_refs.contains(&name)
                || script.effective_assignments().any(|a| {
                    a.name.as_bytes() == name && inputs.layout.provided_symbols.contains(&a.id)
                })
        };
        let assigned = script
            .effective_assignments()
            .filter(|a| {
                script.default_overrides(&a.name) || inputs.layout.provided_symbols.contains(&a.id)
            })
            .map(|a| a.name.as_bytes());
        for name in script.symbol_refs().into_iter().chain(assigned) {
            let Some(binding) = cursor.binding(name, true) else {
                continue;
            };
            if !script.default_overrides(name)
                && (!demanded(name)
                    || explicit(script, name)
                    || inputs
                        .layout
                        .object_symbols
                        .get(name)
                        .is_some_and(|s| !matches!(s, ObjSym::Bound(_))))
            {
                continue;
            }
            values.insert(name.to_vec(), binding.value);
            sections.insert(name.to_vec(), SymbolSection::Absolute);
        }
    }
    (values, sections)
}
pub(crate) fn explicit(script: &Sections, name: &[u8]) -> bool {
    script
        .effective_assignments()
        .any(|a| a.name.as_bytes() == name && !a.provide)
}
impl DefaultCursor {
    /// PROVIDE cannot replace a default definition or a strong input/user one.
    /// The separate initial and final bindings keep earlier aliases observable.
    pub fn provided(&self, assignment: &Assign, script: &Sections) -> bool {
        assignment.provide
            && script.default_overrides(b"_end")
            && self.binding(&assignment.name, true).is_some()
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
