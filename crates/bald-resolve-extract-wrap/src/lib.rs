//! The binding LLD transfers from an eager original to its wrapper.
use bald_input_types::{GsymMeta, LazySym, ObjectFile};
use bald_resolve_extract_types::{ExtractionInput, ExtractionView};

/// Option roots are literal except real aliases; wrapper binding is captured
/// from the original before forcing the real-name alias itself.
pub fn roots<'link, T: ExtractionInput<'link>>(
    files: &[T],
    undefined: &[bald_script_name::Name],
    wrap: &[String],
    lazy: impl Fn(&[u8]) -> bool,
) -> Vec<bald_script_name::Name> {
    let slots = slots(wrap);
    let mut stats = vec![BindingStats::default(); wrap.len()];
    for file in files {
        observe(file, &slots, &mut stats);
    }
    roots_from(undefined, wrap, &slots, &stats, lazy)
}

/// `roots`, given each wrapped name's observations at its slot.
fn roots_from(
    undefined: &[bald_script_name::Name],
    wrap: &[String],
    slots: &rustc_hash::FxHashMap<&[u8], usize>,
    stats: &[BindingStats],
    lazy: impl Fn(&[u8]) -> bool,
) -> Vec<bald_script_name::Name> {
    let mut roots = Vec::new();
    for root in undefined {
        if let Some(original) = root.strip_prefix(b"__real_")
            && let Some(&slot) = slots.get(original)
        {
            if stats[slot].real_root() {
                roots.push(original.into());
            }
        } else {
            roots.push(root.clone());
        }
    }
    for name in wrap {
        let forced = undefined.iter().any(|root| root.as_bytes() == name.as_bytes());
        let slot = slots.get(name.as_bytes()).copied().unwrap_or_else(|| unreachable!());
        if stats[slot].forces(lazy(name.as_bytes()), forced) {
            roots.push(format!("__wrap_{name}").into());
        }
    }
    roots
}

/// Each distinct wrapped name's slot: the index of its first listing.
fn slots(names: &[String]) -> rustc_hash::FxHashMap<&[u8], usize> {
    let mut slots = rustc_hash::FxHashMap::default();
    for (index, name) in names.iter().enumerate() {
        slots.entry(name.as_bytes()).or_insert(index);
    }
    slots
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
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
    /// Fold in a later input's observations, exactly as noting them after
    /// this one's would: definitions and references accumulate, and the
    /// first shared mention keeps fixing the shared binding.
    fn absorb(&mut self, later: &Self) {
        self.definition = match (self.definition, later.definition) {
            (Some(earlier), Some(later)) => Some(earlier || later),
            (earlier, later) => earlier.or(later),
        };
        self.dso = self.dso.or(later.dso);
        self.strong |= later.strong;
        self.weak |= later.weak;
        self.dso_strong |= later.dso_strong;
        self.dso_weak |= later.dso_weak;
    }
    /// `binding`'s triple from these observations.
    fn binding(&self) -> (Option<bool>, bool, bool) {
        let regular = self.strong || self.weak;
        (
            self.definition.or_else(|| (!regular).then_some(self.dso).flatten()),
            if regular { self.strong } else { self.dso_strong },
            if regular { self.weak } else { self.dso_weak },
        )
    }
    fn forces(&self, lazy: bool, forced: bool) -> bool {
        let (definition, strong, weak) = self.binding();
        definition.unwrap_or(strong || forced || lazy && !weak)
    }
    fn real_root(&self) -> bool {
        let (definition, strong, weak) = self.binding();
        definition.is_some() || strong || !weak
    }
}

/// Note, in order, the same eager binding observations `binding` makes,
/// for each wrapped name at its slot.
fn observe<'link, T: ExtractionInput<'link>>(
    file: &T,
    slots: &rustc_hash::FxHashMap<&[u8], usize>,
    stats: &mut [BindingStats],
) {
    // A slot names the whole symbol name, or a definition's name before its
    // default version, so it starts the name. Test the first byte and then
    // the prefixes before measuring or hashing millions of mangled names.
    let mut first = [false; 256];
    for name in slots.keys() {
        first[usize::from(name.first().copied().unwrap_or(0))] = true;
    }
    let candidate = |tail: &[u8]| {
        first[usize::from(tail.first().copied().unwrap_or(0))] && slots.keys().any(|name| tail.starts_with(name))
    };
    let routes = || bald_name_routes::Routes::new(slots.iter().map(|(&name, &slot)| (name, slot)));
    match file.extraction_view() {
        ExtractionView::Object(object) => {
            // Without versions a slot names the whole symbol name.
            let routes = (!object.versioned_globals && complete(object)).then(routes);
            for (index, symbol) in object.symbols[object.first_global..].iter().enumerate() {
                let definition = !symbol.is_undef();
                let slot = match (&routes, object.gsym_meta.get(index)) {
                    (Some(routes), Some(meta)) => routes.find(meta.len, meta.h, || object.sym_name(symbol)),
                    _ if !object.strtab.get(symbol.st_name as usize..).is_none_or(candidate) => None,
                    _ => slots.get(symbol_name(object.sym_name(symbol), definition)).copied(),
                };
                if let Some(slot) = slot {
                    stats[slot].note(definition, symbol.binding() != 2);
                }
            }
        }
        ExtractionView::Summary { syms, meta, lazy: false, .. } => {
            let routes = (meta.len() == syms.len()).then(routes);
            for (index, symbol) in syms.iter().enumerate() {
                let (name, definition, strong) = match symbol {
                    LazySym::Def(name) => (*name, true, false),
                    LazySym::StrongDef(name) | LazySym::Common(name) => (*name, true, true),
                    LazySym::StrongUndef(name) => (*name, false, true),
                    LazySym::WeakUndef(name) => (*name, false, false),
                };
                // Only a default-version definition answers for a shorter name.
                let slot = match (&routes, meta.get(index)) {
                    (Some(routes), Some(meta)) if meta.flags & GsymMeta::DEFAULT_VERSION == 0 => {
                        routes.find(meta.len, meta.h, || name)
                    }
                    _ if !candidate(name) => None,
                    _ => slots.get(symbol_name(name, definition)).copied(),
                };
                if let Some(slot) = slot {
                    stats[slot].note(definition, strong);
                }
            }
        }
        ExtractionView::Dso(library) => {
            for (&name, &slot) in slots {
                if let Some(symbol) = library.definition(name) {
                    stats[slot].dso.get_or_insert(!symbol.weak);
                }
            }
            for reference in &library.refs {
                if let Some(&slot) = slots.get(reference.name) {
                    let binding = &mut stats[slot];
                    // The first shared mention fixes LLD's original binding,
                    // including an undefined weak symbol before a definition.
                    binding.dso.get_or_insert(reference.kind == bald_dynamic::DsoRefKind::Strong);
                    binding.dso_strong |= reference.kind == bald_dynamic::DsoRefKind::Strong;
                    binding.dso_weak |= reference.kind == bald_dynamic::DsoRefKind::Weak;
                }
            }
        }
        ExtractionView::Summary { lazy: true, .. } => {}
    }
}

pub fn forces_wrapper<'link, T: ExtractionInput<'link>>(files: &[T], name: &[u8], lazy: bool, forced: bool) -> bool {
    let (definition, strong, weak) = binding(files, name);
    definition.unwrap_or(strong || forced || lazy && !weak)
}

/// A forced real-name alias does not strengthen an unextracted weak Lazy.
pub fn real_root<'link, T: ExtractionInput<'link>>(files: &[T], name: &[u8]) -> bool {
    let (definition, strong, weak) = binding(files, name);
    definition.is_some() || strong || !weak
}
fn binding<'link, T: ExtractionInput<'link>>(files: &[T], name: &[u8]) -> (Option<bool>, bool, bool) {
    let mut stats = BindingStats::default();
    for file in files {
        match file.extraction_view() {
            ExtractionView::Object(object) => {
                for symbol in &object.symbols[object.first_global..] {
                    if symbol_name(object.sym_name(symbol), !symbol.is_undef()) == name {
                        stats.note(!symbol.is_undef(), symbol.binding() != 2);
                    }
                }
            }
            ExtractionView::Summary { syms, lazy: false, .. } => {
                for symbol in syms {
                    let (original, definition, strong) = match symbol {
                        LazySym::Def(original) => (*original, true, false),
                        LazySym::StrongDef(original) | LazySym::Common(original) => (*original, true, true),
                        LazySym::StrongUndef(original) => (*original, false, true),
                        LazySym::WeakUndef(original) => (*original, false, false),
                    };
                    if symbol_name(original, definition) == name {
                        stats.note(definition, strong);
                    }
                }
            }
            ExtractionView::Dso(library) => {
                if let Some(symbol) = library.definition(name) {
                    stats.dso.get_or_insert(!symbol.weak);
                }
                if let Some(reference) = library.refs.iter().find(|r| r.name == name) {
                    stats.dso.get_or_insert(reference.kind == bald_dynamic::DsoRefKind::Strong);
                }
                stats.dso_weak |=
                    library.refs.iter().any(|r| r.name == name && r.kind == bald_dynamic::DsoRefKind::Weak);
                stats.dso_strong |=
                    library.refs.iter().any(|r| r.name == name && r.kind == bald_dynamic::DsoRefKind::Strong);
            }
            ExtractionView::Summary { lazy: true, .. } => {}
        }
    }
    stats.binding()
}

/// Each deferred name is demanded once, even when an input's versioned
/// spelling differs from the symbol-table alias that satisfied it.
///
/// One value serves one selection: its inputs and wrapped names never
/// change, so what they say about the wrapped names is read once.
#[derive(Default)]
pub struct RealRoots {
    seeded: rustc_hash::FxHashSet<bald_script_name::Name>,
    /// By wrapped-name index, `real_root` over every input.
    real: Option<Vec<bool>>,
    /// Each input's observations of the wrapped names once it is live, as
    /// (slot, observations) pairs that differ from none.
    observed: Vec<Option<Vec<(usize, BindingStats)>>>,
    /// Each input's real-name reads and definitions once it is live.
    read: Vec<Option<RealFacts>>,
}
impl RealRoots {
    pub fn demand<'link, T: ExtractionInput<'link>>(
        &mut self,
        files: &[T],
        live: &[bool],
        wrap: &[String],
    ) -> Vec<bald_script_name::Name> {
        if wrap.is_empty() {
            return Vec::new();
        }
        let originals = originals(wrap);
        let Self { seeded, real, read, .. } = self;
        read.resize_with(files.len(), || None);
        fill_new(files, live, read, |file| real_facts(file, &originals));
        let facts = read.iter().zip(live).filter(|(_, live)| **live).filter_map(|(facts, _)| facts.as_ref());
        let mut roots = late_roots_from(wrap, facts, |index| {
            real.get_or_insert_with(|| {
                use rayon::prelude::*;
                let slots = slots(wrap);
                let empty = || vec![BindingStats::default(); wrap.len()];
                // `absorb` folds a later input in as noting it after would,
                // and rayon reduces adjacent runs in order.
                let stats = (files.par_iter().with_min_len(64))
                    .fold(empty, |mut stats, file| {
                        observe(file, &slots, &mut stats);
                        stats
                    })
                    .reduce(empty, |mut earlier, later| {
                        earlier.iter_mut().zip(&later).for_each(|(earlier, later)| earlier.absorb(later));
                        earlier
                    });
                wrap.iter().map(|name| stats[slots[name.as_bytes()]].real_root()).collect()
            })[index]
        });
        roots.retain(|name| seeded.insert(name.clone()));
        roots
    }
}

/// Record `read` for each live input not yet recorded, in parallel.
fn fill_new<'link, T: ExtractionInput<'link>, F: Send>(
    files: &[T],
    live: &[bool],
    recorded: &mut [Option<F>],
    read: impl Fn(&T) -> F + Sync,
) {
    use rayon::prelude::*;
    (recorded.par_iter_mut().zip(files).zip(live))
        .with_min_len(64)
        .filter(|((recorded, _), live)| **live && recorded.is_none())
        .for_each(|((recorded, file), _)| *recorded = Some(read(file)));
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
    let originals = originals(wrap);
    let facts: Vec<RealFacts> =
        (files.iter().zip(live)).filter(|(_, live)| **live).map(|(file, _)| real_facts(file, &originals)).collect();
    late_roots_from(wrap, facts.iter(), |index| real_root(files, wrap[index].as_bytes()))
}

/// Each wrapped name's index; a repeated name keeps its last.
fn originals(wrap: &[String]) -> rustc_hash::FxHashMap<&[u8], usize> {
    wrap.iter().enumerate().map(|(index, name)| (name.as_bytes(), index)).collect()
}

/// What one input says about real-name demand, by wrapped-name index.
struct RealFacts {
    /// The originals it reads through `__real_` references.
    reads: Vec<usize>,
    /// The originals it defines.
    defines: Vec<usize>,
}

fn real_facts<'link, T: ExtractionInput<'link>>(
    file: &T,
    originals: &rustc_hash::FxHashMap<&[u8], usize>,
) -> RealFacts {
    let mut facts = RealFacts { reads: Vec::new(), defines: Vec::new() };
    // Both facts match whole names, versioned or not.
    let routes = || {
        let reals: Vec<Vec<u8>> = originals.keys().map(|name| [b"__real_".as_slice(), name].concat()).collect();
        let reads = (reals.iter().zip(originals.values())).map(|(real, &index)| (real.as_slice(), index));
        let defines = originals.iter().map(|(&name, &index)| (name, index));
        (bald_name_routes::Routes::new(reads), bald_name_routes::Routes::new(defines))
    };
    let mut note = |(reads, defines): &(bald_name_routes::Routes, bald_name_routes::Routes),
                    meta: &GsymMeta,
                    undefined: bool,
                    name: &dyn Fn() -> &'link [u8]| {
        if undefined && let Some(index) = reads.find(meta.len, meta.h, name) {
            facts.reads.push(index);
        } else if !undefined && let Some(index) = defines.find(meta.len, meta.h, name) {
            facts.defines.push(index);
        }
    };
    match file.extraction_view() {
        ExtractionView::Object(object) if complete(object) => {
            let routes = routes();
            for (symbol, meta) in object.symbols[object.first_global..].iter().zip(object.gsym_meta) {
                note(&routes, meta, symbol.is_undef(), &|| object.sym_name(symbol));
            }
            return facts;
        }
        ExtractionView::Summary { syms, meta, .. } if meta.len() == syms.len() => {
            let routes = routes();
            for (symbol, meta) in syms.iter().zip(meta) {
                let name = symbol.name();
                note(&routes, meta, matches!(symbol, LazySym::StrongUndef(_) | LazySym::WeakUndef(_)), &|| name);
            }
            return facts;
        }
        ExtractionView::Object(_) | ExtractionView::Summary { .. } | ExtractionView::Dso(_) => {}
    }
    let mut read = |name: &[u8]| {
        if let Some(name) = name.strip_prefix(b"__real_")
            && let Some(&index) = originals.get(name)
        {
            facts.reads.push(index);
        }
    };
    match file.extraction_view() {
        ExtractionView::Object(object) => {
            for symbol in &object.symbols[object.first_global..] {
                // Test the prefix in place before measuring the (long) name.
                if symbol.is_undef()
                    && object.strtab.get(symbol.st_name as usize..).is_none_or(|tail| tail.starts_with(b"__real_"))
                {
                    read(object.sym_name(symbol));
                }
            }
        }
        ExtractionView::Summary { syms, .. } => {
            for symbol in syms {
                if let LazySym::StrongUndef(name) | LazySym::WeakUndef(name) = symbol {
                    read(name);
                }
            }
        }
        ExtractionView::Dso(library) => {
            for reference in &library.refs {
                read(reference.name);
            }
        }
    }
    let mut define = |name: &[u8]| {
        if let Some(&index) = originals.get(name) {
            facts.defines.push(index);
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
                    LazySym::Def(name) | LazySym::StrongDef(name) | LazySym::Common(name) => define(name),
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
    facts
}

/// The originals some live input reads through `__real_` that no live
/// input defines and whose real alias may be forced (`real`, by index).
/// LLD preserves a regular undefined binding when adding the late demand.
fn late_roots_from<'a>(
    wrap: &[String],
    facts: impl Iterator<Item = &'a RealFacts>,
    mut real: impl FnMut(usize) -> bool,
) -> Vec<bald_script_name::Name> {
    let mut demanded = vec![false; wrap.len()];
    let mut defined = vec![false; wrap.len()];
    for facts in facts {
        facts.reads.iter().for_each(|&index| demanded[index] = true);
        facts.defines.iter().for_each(|&index| defined[index] = true);
    }
    (wrap.iter().enumerate())
        .filter(|&(index, _)| demanded[index] && !defined[index] && real(index))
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
    names.iter().filter(|n| pending.remove(n.as_bytes())).cloned().collect()
}

/// Treat extracted member summaries as regular definitions when measuring binding.
struct LiveInput<'a, T>(&'a T);
impl<'link, T: ExtractionInput<'link>> ExtractionInput<'link> for LiveInput<'_, T> {
    fn extraction_view(&self) -> ExtractionView<'_, 'link> {
        match self.0.extraction_view() {
            ExtractionView::Summary { name, data, syms, meta, .. } => {
                ExtractionView::Summary { name, data, syms, meta, lazy: false }
            }
            other @ (ExtractionView::Object(_) | ExtractionView::Dso(_)) => other,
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
        let slots = slots(wrap);
        self.observed.resize_with(files.len(), || None);
        fill_new(files, live, &mut self.observed, |file| {
            let mut seen = vec![BindingStats::default(); wrap.len()];
            observe(&LiveInput(file), &slots, &mut seen);
            (seen.into_iter().enumerate()).filter(|(_, seen)| *seen != BindingStats::default()).collect()
        });
        let mut stats = vec![BindingStats::default(); wrap.len()];
        let observed = self.observed.iter().zip(live).filter(|(_, live)| **live);
        for (slot, seen) in observed.filter_map(|(observed, _)| observed.as_ref()).flatten() {
            stats[*slot].absorb(seen);
        }
        let mut roots = roots_from(undefined, wrap, &slots, &stats, lazy);
        // Initial option roots have already had their unused-root policy.
        // Only newly synthesized wrapper demands belong in the late drain.
        roots.retain(|name| !undefined.contains(name) && self.seeded.insert(name.clone()));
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

/// A defined original gives even its weak IR uses a defined wrapper binding.
/// GNU plugin codegen applies wrapping after combining the IR units.
pub fn plugin_roots<'link, T: ExtractionInput<'link>>(
    files: &[T],
    initial: &[bald_script_name::Name],
    wrap: &[String],
) -> Vec<bald_script_name::Name> {
    let mut weak = rustc_hash::FxHashSet::default();
    for file in files.iter().filter(|file| file.is_plugin_input()) {
        if let ExtractionView::Summary { syms, lazy: false, .. } = file.extraction_view() {
            weak.extend(syms.iter().filter_map(|symbol| {
                if let bald_input_types::LazySym::WeakUndef(name) = symbol { Some(*name) } else { None }
            }));
        }
    }
    let mut roots = Vec::new();
    for name in wrap {
        if weak.contains(name.as_bytes()) && binding(files, name.as_bytes()).0 == Some(true) {
            roots.push(format!("__wrap_{name}").into());
        }
    }
    if !roots.is_empty() {
        roots.extend_from_slice(initial);
    }
    roots
}

// LLD inserts default-version definitions under their plain spelling.
fn symbol_name(name: &[u8], definition: bool) -> &[u8] {
    if definition && let Some(at) = default_version_at(name) { &name[..at] } else { name }
}

/// The first `@@` in `name`, found from its `@`s: most names have none.
fn default_version_at(name: &[u8]) -> Option<usize> {
    let mut from = 0;
    while let Some(at) = bald_byte_search::find(b'@', &name[from..]) {
        let at = from + at;
        if name.get(at + 1) == Some(&b'@') {
            return Some(at);
        }
        from = at + 1;
    }
    None
}

/// Whether every global of `object` has its parse-time name metadata.
fn complete(object: &ObjectFile) -> bool {
    object.gsym_meta.len() == object.symbols.len() - object.first_global
}
