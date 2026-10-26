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
    if let Some(cursor) = cursor {
        let value_refs = script.value_refs();
        let demanded = |name: &[u8]| {
            value_refs.contains(&name)
                || script.effective_assignments().any(|a| {
                    a.name.as_bytes() == name && inputs.layout.provided_symbols.contains(&a.id)
                })
        };
        let assigned = script
            .effective_assignments()
            .filter(|a| inputs.layout.provided_symbols.contains(&a.id))
            .map(|a| a.name.as_bytes());
        for name in script.symbol_refs().into_iter().chain(assigned) {
            let Some(binding) = cursor.binding(name, true) else {
                continue;
            };
            if !demanded(name) {
                continue;
            }
            if !script.default_overrides(name)
                && (explicit(script, name)
                    || user_provided(script, name)
                    || bald_script_early::name_provided(inputs.layout.early_defined, name)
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
/// A reference preceding PROVIDE activates that user definition before the
/// default script's conditional definition can establish its initial binding.
pub(crate) fn user_provided(script: &Sections, name: &[u8]) -> bool {
    let mut referenced = false;
    for assignment in script.effective_assignments() {
        if assignment.name.as_bytes() == name && assignment.provide {
            return referenced;
        }
        if !assignment.provide {
            let mut refs = Vec::new();
            assignment.expr.value_refs(&mut refs);
            referenced |= refs.contains(&name);
        }
    }
    false
}
impl DefaultCursor {
    /// PROVIDE cannot replace a default definition or a strong input/user one.
    /// The separate initial and final bindings keep earlier aliases observable.
    pub fn provided(&self, assignment: &Assign, inputs: &PassInputs<'_>) -> bool {
        let script = inputs.layout.sections;
        assignment.provide
            && !bald_script_early::input_provided(inputs.layout.early_defined, assignment.id)
            && self.binding(&assignment.name, true).is_some()
            && (script.default_overrides(&assignment.name)
                || !user_provided(script, &assignment.name))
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
