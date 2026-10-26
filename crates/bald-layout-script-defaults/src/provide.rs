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
        for name in bald_script_early::defaults::NAMES {
            if !cursor.queries.demanded(name) {
                continue;
            }
            if !script.default_overrides(name)
                && (cursor.queries.explicit(name)
                    || cursor.queries.user(name)
                    || cursor.queries.input(name)
                    || inputs
                        .layout
                        .object_symbols
                        .get(name)
                        .is_some_and(|symbol| !matches!(symbol, ObjSym::Bound(_))))
            {
                continue;
            }
            values.insert(
                name.to_vec(),
                cursor.binding(name, true).expect("default bound").value,
            );
            sections.insert(name.to_vec(), SymbolSection::Absolute);
        }
    }
    (values, sections)
}
impl DefaultCursor {
    /// PROVIDE cannot replace a default definition or a strong input/user one.
    /// The separate initial and final bindings keep earlier aliases observable.
    pub fn provided(&self, assignment: &Assign, inputs: &PassInputs<'_>) -> bool {
        let script = inputs.layout.sections;
        assignment.provide
            && !bald_script_early::input_provided(inputs.layout.early_defined, assignment.id)
            && self.binding(&assignment.name, true).is_some()
            && (script.default_overrides(&assignment.name) || !self.queries.user(&assignment.name))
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

/// Restore this source's default binding before any command expression runs.
pub fn enter(
    cursor: Option<&DefaultCursor>,
    inputs: &PassInputs<'_>,
    event: bald_layout_script_state::Event,
    values: &mut FxHashMap<Vec<u8>, u64>,
    sections: &mut FxHashMap<Vec<u8>, SymbolSection>,
) {
    use bald_layout_script_state::Event;
    use bald_script_early::{DefaultPhase, FactKind};
    let command = match event {
        Event::Command(command) | Event::Section(_, Some(command)) => command,
        _ => return,
    };
    let (Some(cursor), Some(facts)) = (cursor, inputs.layout.early_defined) else {
        return;
    };
    let script = inputs.layout.sections;
    for fact in facts {
        if fact.assignment.is_some() {
            continue;
        }
        let FactKind::Default {
            command: entry,
            phase,
        } = fact.kind
        else {
            continue;
        };
        if entry != command {
            continue;
        }
        let name = fact.name.as_slice();
        if !script.default_overrides(name)
            && (!values.contains_key(name)
                || cursor.queries.explicit(name)
                || cursor.queries.user(name)
                || cursor.queries.input(name)
                || inputs
                    .layout
                    .object_symbols
                    .get(name)
                    .is_some_and(|symbol| !matches!(symbol, ObjSym::Bound(_))))
        {
            continue;
        }
        if let Some(binding) = cursor.binding(name, phase == DefaultPhase::Before) {
            values.insert(fact.name.clone(), binding.value);
            sections.insert(fact.name.clone(), SymbolSection::Absolute);
        }
    }
}

type SavedBindings = Vec<(Vec<u8>, u64, Option<SymbolSection>)>;
/// Output VMA expressions run in the early sizing environment; AT and body
/// expressions keep the source's ordinary binding environment.
pub fn address(
    cursor: Option<&DefaultCursor>,
    inputs: &PassInputs<'_>,
    expression: &bald_script_expr::Expr,
    values: &mut FxHashMap<Vec<u8>, u64>,
    sections: &mut FxHashMap<Vec<u8>, SymbolSection>,
) -> SavedBindings {
    let mut saved = Vec::new();
    let Some(cursor) = cursor else {
        return saved;
    };
    let script = inputs.layout.sections;
    let mut names = Vec::new();
    expression.value_refs(&mut names);
    for name in names {
        let Some(binding) = cursor.binding(name, true) else {
            continue;
        };
        if saved.iter().any(|(prior, _, _)| prior == name)
            || cursor.queries.explicit(name)
            || !script.default_overrides(name)
                && (cursor.queries.user(name) || cursor.queries.input(name))
        {
            continue;
        }
        if let Some(&value) = values.get(name) {
            let old = sections.insert(name.to_vec(), SymbolSection::Absolute);
            saved.push((name.to_vec(), value, old));
            values.insert(name.to_vec(), binding.value);
        }
    }
    saved
}
pub fn restore(
    saved: SavedBindings,
    values: &mut FxHashMap<Vec<u8>, u64>,
    sections: &mut FxHashMap<Vec<u8>, SymbolSection>,
) {
    for (name, value, section) in saved {
        if let Some(section) = section {
            sections.insert(name.clone(), section);
        } else {
            sections.remove(&name);
        }
        values.insert(name, value);
    }
}
