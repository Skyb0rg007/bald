//! The binding LLD transfers from an eager original to its wrapper.
use crate::{ExtractionInput, ExtractionView};
use bald_input_types::LazySym;

/// Option roots are literal except real aliases; wrapper binding is captured
/// from the original before forcing the real-name alias itself.
pub fn roots<'link, T: ExtractionInput<'link>>(
    files: &[T],
    undefined: &[bald_script_name::Name],
    wrap: &[String],
    lazy: impl Fn(&[u8]) -> bool,
) -> Vec<bald_script_name::Name> {
    let mut roots = Vec::new();
    for root in undefined {
        if let Some(original) = root.strip_prefix(b"__real_")
            && wrap.iter().any(|name| name.as_bytes() == original)
        {
            if real_root(files, original) {
                roots.push(original.into());
            }
        } else {
            roots.push(root.clone());
        }
    }
    let batch = (wrap.len() >= 4).then(|| bindings(files, wrap));
    for name in wrap {
        let forced = undefined
            .iter()
            .any(|root| root.as_bytes() == name.as_bytes());
        let lazy = lazy(name.as_bytes());
        let force = if let Some(batch) = &batch {
            batch[name.as_bytes()].forces(lazy, forced)
        } else {
            forces_wrapper(files, name.as_bytes(), lazy, forced)
        };
        if force {
            roots.push(format!("__wrap_{name}").into());
        }
    }
    roots
}

#[derive(Default)]
struct BindingStats {
    definition: Option<bool>,
    dso: Option<bool>,
    strong: bool,
    weak: bool,
}
impl BindingStats {
    fn note(&mut self, definition: bool, strong: bool) {
        if definition {
            self.definition = Some(self.definition.unwrap_or(false) || strong);
        } else {
            self.strong |= strong;
            self.weak |= !strong;
        }
    }
    fn forces(&self, lazy: bool, forced: bool) -> bool {
        self.definition
            .or(self.dso)
            .unwrap_or(self.strong || forced || lazy && !self.weak)
    }
}
/// Batch the same eager binding observations used by `forces_wrapper`.
fn bindings<'a, 'link, T: ExtractionInput<'link>>(
    files: &[T],
    names: &'a [String],
) -> rustc_hash::FxHashMap<&'a [u8], BindingStats> {
    let mut result: rustc_hash::FxHashMap<_, _> = names
        .iter()
        .map(|name| (name.as_bytes(), BindingStats::default()))
        .collect();
    for file in files {
        match file.extraction_view() {
            ExtractionView::Object(object) => {
                for symbol in &object.symbols[object.first_global..] {
                    if let Some(binding) = result.get_mut(object.sym_name(symbol)) {
                        binding.note(!symbol.is_undef(), symbol.binding() != 2);
                    }
                }
            }
            ExtractionView::Summary {
                syms, lazy: false, ..
            } => {
                for symbol in syms {
                    let (name, definition, strong) = match symbol {
                        LazySym::Def(name) => (*name, true, false),
                        LazySym::StrongDef(name) | LazySym::Common(name) => (*name, true, true),
                        LazySym::StrongUndef(name) => (*name, false, true),
                        LazySym::WeakUndef(name) => (*name, false, false),
                    };
                    if let Some(binding) = result.get_mut(name) {
                        binding.note(definition, strong);
                    }
                }
            }
            ExtractionView::Dso(library) => {
                for (&name, binding) in &mut result {
                    if let Some(symbol) = library.definition(name) {
                        binding.dso = Some(!symbol.weak);
                    }
                }
                for reference in &library.refs {
                    if let Some(binding) = result.get_mut(reference.name) {
                        binding.strong |= reference.kind == bald_dynamic::DsoRefKind::Strong;
                        binding.weak |= reference.kind == bald_dynamic::DsoRefKind::Weak;
                    }
                }
            }
            ExtractionView::Summary { lazy: true, .. } => {}
        }
    }
    result
}

pub fn forces_wrapper<'link, T: ExtractionInput<'link>>(
    files: &[T],
    name: &[u8],
    lazy: bool,
    forced: bool,
) -> bool {
    let (definition, strong, weak) = binding(files, name);
    definition.unwrap_or(strong || forced || lazy && !weak)
}

/// A forced real-name alias does not strengthen an unextracted weak Lazy.
pub fn real_root<'link, T: ExtractionInput<'link>>(files: &[T], name: &[u8]) -> bool {
    let (definition, strong, weak) = binding(files, name);
    definition.is_some() || strong || !weak
}
fn binding<'link, T: ExtractionInput<'link>>(
    files: &[T],
    name: &[u8],
) -> (Option<bool>, bool, bool) {
    let (mut definition, mut strong_reference, mut weak_reference, mut dso) =
        (None, false, false, None);
    for file in files {
        match file.extraction_view() {
            ExtractionView::Object(object) => {
                for symbol in &object.symbols[object.first_global..] {
                    if object.sym_name(symbol) != name {
                        continue;
                    }
                    let strong = symbol.binding() != 2;
                    if symbol.is_undef() {
                        strong_reference |= strong;
                        weak_reference |= !strong;
                    } else {
                        definition = Some(definition.unwrap_or(false) || strong);
                    }
                }
            }
            ExtractionView::Summary {
                syms, lazy: false, ..
            } => {
                for symbol in syms {
                    match symbol {
                        LazySym::Def(original) if *original == name => {
                            definition.get_or_insert(false);
                        }
                        LazySym::StrongDef(original) | LazySym::Common(original)
                            if *original == name =>
                        {
                            definition = Some(true)
                        }
                        LazySym::StrongUndef(original) if *original == name => {
                            strong_reference = true
                        }
                        LazySym::WeakUndef(original) if *original == name => weak_reference = true,
                        LazySym::Def(_)
                        | LazySym::StrongDef(_)
                        | LazySym::Common(_)
                        | LazySym::StrongUndef(_)
                        | LazySym::WeakUndef(_) => {}
                    }
                }
            }
            ExtractionView::Dso(library) => {
                if let Some(symbol) = library.definition(name) {
                    dso = Some(!symbol.weak);
                }
                weak_reference |= library
                    .refs
                    .iter()
                    .any(|r| r.name == name && r.kind == bald_dynamic::DsoRefKind::Weak);
                strong_reference |= library
                    .refs
                    .iter()
                    .any(|r| r.name == name && r.kind == bald_dynamic::DsoRefKind::Strong);
            }
            ExtractionView::Summary { lazy: true, .. } => {}
        }
    }
    (definition.or(dso), strong_reference, weak_reference)
}

/// Each deferred name is demanded once, even when an input's versioned
/// spelling differs from the symbol-table alias that satisfied it.
#[derive(Default)]
pub struct RealRoots {
    seeded: rustc_hash::FxHashSet<bald_script_name::Name>,
}
impl RealRoots {
    pub fn demand<'link, T: ExtractionInput<'link>>(
        &mut self,
        files: &[T],
        live: &[bool],
        wrap: &[String],
    ) -> Vec<bald_script_name::Name> {
        let mut roots = late_roots(files, live, wrap);
        roots.retain(|name| self.seeded.insert(name.clone()));
        roots
    }
}

/// Strong real-name demands are applied after the original input scan.
pub fn late_roots<'link, T: ExtractionInput<'link>>(
    files: &[T],
    live: &[bool],
    wrap: &[String],
) -> Vec<bald_script_name::Name> {
    if wrap.is_empty() {
        return Vec::new();
    }
    let originals: rustc_hash::FxHashMap<_, _> = wrap
        .iter()
        .enumerate()
        .map(|(i, name)| (name.as_bytes(), i))
        .collect();
    let mut demanded = vec![false; wrap.len()];
    // Most wrapped links have no strong real-name reads. Do not inspect
    // providers or allocate real-name strings on that path.
    for (index, file) in files.iter().enumerate() {
        if !live[index] {
            continue;
        }
        let mut demand = |name: &[u8]| {
            if let Some(name) = name.strip_prefix(b"__real_")
                && let Some(&index) = originals.get(name)
            {
                demanded[index] = true;
            }
        };
        match file.extraction_view() {
            ExtractionView::Object(object) => {
                for symbol in &object.symbols[object.first_global..] {
                    if symbol.is_undef() && symbol.binding() != 2 {
                        demand(object.sym_name(symbol));
                    }
                }
            }
            ExtractionView::Summary { syms, .. } => {
                for symbol in syms {
                    if let LazySym::StrongUndef(name) = symbol {
                        demand(name);
                    }
                }
            }
            ExtractionView::Dso(library) => {
                for reference in &library.refs {
                    if reference.kind == bald_dynamic::DsoRefKind::Strong {
                        demand(reference.name);
                    }
                }
            }
        }
    }
    let mut remaining = demanded.iter().filter(|&&needed| needed).count();
    if remaining == 0 {
        return Vec::new();
    }
    for (index, file) in files.iter().enumerate() {
        if !live[index] {
            continue;
        }
        let mut define = |name: &[u8]| {
            if let Some(&index) = originals.get(name)
                && demanded[index]
            {
                demanded[index] = false;
                remaining -= 1;
            }
        };
        match file.extraction_view() {
            ExtractionView::Object(object) => {
                for symbol in &object.symbols[object.first_global..] {
                    if !symbol.is_undef() {
                        define(object.sym_name(symbol));
                    }
                }
            }
            ExtractionView::Summary { syms, .. } => {
                for symbol in syms {
                    match symbol {
                        LazySym::Def(name) | LazySym::StrongDef(name) | LazySym::Common(name) => {
                            define(name)
                        }
                        LazySym::StrongUndef(_) | LazySym::WeakUndef(_) => {}
                    }
                }
            }
            ExtractionView::Dso(library) => {
                for name in originals.keys() {
                    if library.definition(name).is_some() {
                        define(name);
                    }
                }
            }
        }
        if remaining == 0 {
            return Vec::new();
        }
    }
    wrap.iter()
        .enumerate()
        .filter_map(|(i, name)| demanded[i].then(|| name.as_str().into()))
        .collect()
}
