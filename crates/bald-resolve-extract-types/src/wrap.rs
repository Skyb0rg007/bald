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
    dso_strong: bool,
    dso_weak: bool,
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
        let regular = self.strong || self.weak;
        let strong = if regular {
            self.strong
        } else {
            self.dso_strong
        };
        let weak = if regular { self.weak } else { self.dso_weak };
        self.definition
            .or_else(|| (!regular).then_some(self.dso).flatten())
            .unwrap_or(strong || forced || lazy && !weak)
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
                    if let Some(binding) =
                        result.get_mut(symbol_name(object.sym_name(symbol), !symbol.is_undef()))
                    {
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
                    if let Some(binding) = result.get_mut(symbol_name(name, definition)) {
                        binding.note(definition, strong);
                    }
                }
            }
            ExtractionView::Dso(library) => {
                for (&name, binding) in &mut result {
                    if let Some(symbol) = library.definition(name) {
                        binding.dso.get_or_insert(!symbol.weak);
                    }
                }
                for reference in &library.refs {
                    if let Some(binding) = result.get_mut(reference.name) {
                        binding
                            .dso
                            .get_or_insert(reference.kind == bald_dynamic::DsoRefKind::Strong);
                        binding.dso_strong |= reference.kind == bald_dynamic::DsoRefKind::Strong;
                        binding.dso_weak |= reference.kind == bald_dynamic::DsoRefKind::Weak;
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
    let (mut dso_strong, mut dso_weak) = (false, false);
    for file in files {
        match file.extraction_view() {
            ExtractionView::Object(object) => {
                for symbol in &object.symbols[object.first_global..] {
                    if symbol_name(object.sym_name(symbol), !symbol.is_undef()) != name {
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
                        LazySym::Def(original) if symbol_name(original, true) == name => {
                            definition.get_or_insert(false);
                        }
                        LazySym::StrongDef(original) | LazySym::Common(original)
                            if symbol_name(original, true) == name =>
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
                    dso.get_or_insert(!symbol.weak);
                }
                if let Some(reference) = library.refs.iter().find(|r| r.name == name) {
                    dso.get_or_insert(reference.kind == bald_dynamic::DsoRefKind::Strong);
                }
                dso_weak |= library
                    .refs
                    .iter()
                    .any(|r| r.name == name && r.kind == bald_dynamic::DsoRefKind::Weak);
                dso_strong |= library
                    .refs
                    .iter()
                    .any(|r| r.name == name && r.kind == bald_dynamic::DsoRefKind::Strong);
            }
            ExtractionView::Summary { lazy: true, .. } => {}
        }
    }
    let regular = strong_reference || weak_reference;
    (
        definition.or_else(|| (!regular).then_some(dso).flatten()),
        if regular {
            strong_reference
        } else {
            dso_strong
        },
        if regular { weak_reference } else { dso_weak },
    )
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

/// Real-name demands are applied after the original input scan.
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
    // Most wrapped links have no real-name reads. Do not inspect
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
                    if symbol.is_undef() {
                        demand(object.sym_name(symbol));
                    }
                }
            }
            ExtractionView::Summary { syms, .. } => {
                for symbol in syms {
                    if let LazySym::StrongUndef(name) | LazySym::WeakUndef(name) = symbol {
                        demand(name);
                    }
                }
            }
            ExtractionView::Dso(library) => {
                for reference in &library.refs {
                    demand(reference.name);
                }
            }
        }
    }
    let mut remaining = demanded.iter().filter(|&&needed| needed).count();
    if remaining == 0 {
        return Vec::new();
    }
    // LLD preserves a regular undefined binding when adding the late demand.
    for (i, name) in wrap.iter().enumerate() {
        if demanded[i] && !real_root(files, name.as_bytes()) {
            demanded[i] = false;
            remaining -= 1;
        }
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
        .filter(|(i, _)| demanded[*i])
        .map(|(_, name)| name.as_str().into())
        .collect()
}

/// Script reads only fetch names still undefined after the input scan.
pub fn unresolved_roots<'link, T: ExtractionInput<'link>>(
    files: &[T],
    live: &[bool],
    names: &[bald_script_name::Name],
) -> Vec<bald_script_name::Name> {
    if names.is_empty() {
        return Vec::new();
    }
    let mut pending: rustc_hash::FxHashSet<_> = names.iter().map(|n| n.as_bytes()).collect();
    for (i, file) in files.iter().enumerate() {
        if !live[i] {
            continue;
        }
        match file.extraction_view() {
            ExtractionView::Object(object) => {
                for sym in &object.symbols[object.first_global..] {
                    if !sym.is_undef() {
                        pending.remove(object.sym_name(sym));
                    }
                }
            }
            ExtractionView::Summary { syms, .. } => {
                for sym in syms {
                    match sym {
                        LazySym::Def(n) | LazySym::StrongDef(n) | LazySym::Common(n) => {
                            pending.remove(n);
                        }
                        LazySym::StrongUndef(_) | LazySym::WeakUndef(_) => {}
                    }
                }
            }
            ExtractionView::Dso(dso) => {
                pending.retain(|n| dso.definition(n).is_none());
            }
        }
    }
    names
        .iter()
        .filter(|n| pending.remove(n.as_bytes()))
        .cloned()
        .collect()
}

/// Treat extracted member summaries as regular definitions when measuring binding.
struct LiveInput<'a, T>(&'a T);
impl<'link, T: ExtractionInput<'link>> ExtractionInput<'link> for LiveInput<'_, T> {
    fn extraction_view(&self) -> ExtractionView<'_, 'link> {
        match self.0.extraction_view() {
            ExtractionView::Summary {
                name,
                data,
                syms,
                meta,
                ..
            } => ExtractionView::Summary {
                name,
                data,
                syms,
                meta,
                lazy: false,
            },
            other => other,
        }
    }
}
impl RealRoots {
    pub fn wrappers<'link, T: ExtractionInput<'link>>(
        &mut self,
        undefined: &[bald_script_name::Name],
        files: &[T],
        live: &[bool],
        wrap: &[String],
        lazy: impl Fn(&[u8]) -> bool,
    ) -> Vec<bald_script_name::Name> {
        let selected: Vec<_> = files
            .iter()
            .zip(live)
            .filter(|(_, live)| **live)
            .map(|(file, _)| LiveInput(file))
            .collect();
        let mut roots = roots(&selected, undefined, wrap, lazy);
        roots.retain(|name| self.seeded.insert(name.clone()));
        roots
    }
}

pub fn option_roots<'link, T: ExtractionInput<'link>>(
    files: &[T],
    undefined: &[bald_script_name::Name],
    wrap: &[String],
) -> Vec<bald_script_name::Name> {
    undefined
        .iter()
        .filter_map(|root| {
            if let Some(original) = root.strip_prefix(b"__real_")
                && wrap.iter().any(|name| name.as_bytes() == original)
            {
                real_root(files, original).then(|| original.into())
            } else {
                Some(root.clone())
            }
        })
        .collect()
}

// LLD inserts default-version definitions under their plain spelling.
fn symbol_name(name: &[u8], definition: bool) -> &[u8] {
    if definition && let Some(at) = name.windows(2).position(|w| w == b"@@") {
        &name[..at]
    } else {
        name
    }
}
