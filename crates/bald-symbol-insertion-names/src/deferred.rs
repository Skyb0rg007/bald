//! Borrow input views; expand archive catalogs only once ranks are planned.
use crate::{Insertion, Insertions, Name, Part, kind, push_names};
use bald_input_storage::LinkStorage;
use bald_input_types::{GsymMeta, LazySym, RawInput};
use rustc_hash::{FxHashMap, FxHashSet};

pub(super) enum Source<'a> {
    Archive(u32, &'a str),
    Dso(u32, String),
    Opaque(u32, &'a str, bool),
    Symbols(u32, &'a [LazySym<'a>], &'a [GsymMeta], bool),
}

pub fn capture<'a>(storage: &'a LinkStorage, raw: &[RawInput<'a>]) -> Insertions<'a> {
    let mut out = Insertions::default();
    let mut archives = FxHashSet::default();
    let mut previous_archive = None;
    for (position, input) in raw.iter().enumerate() {
        let position = u32::try_from(position).expect("fewer than 2^32 inputs");
        match input {
            RawInput::Object(file) => out.parts.push(Part::Object(position, file)),
            RawInput::Member(member) => {
                let archive = &member.name[..member.archive_name_len as usize];
                if previous_archive == Some(archive) || archives.contains(archive) {
                    continue;
                }
                if !archive.is_empty() && storage.has_archive_symbols(archive) {
                    previous_archive = Some(archive);
                    if archives.insert(archive) {
                        out.deferred.push(Source::Archive(position, archive));
                    }
                } else {
                    out.deferred.push(Source::Symbols(position, member.syms, member.meta, true));
                }
            }
            RawInput::Lto(unit) => {
                if let Some(symbols) = unit.syms {
                    out.deferred.push(Source::Symbols(position, symbols, unit.meta, unit.archive_name_len != 0));
                } else {
                    out.deferred.push(Source::Opaque(position, unit.name, unit.archive_name_len != 0));
                }
            }
            RawInput::Dso(dso) => out.deferred.push(Source::Dso(position, dso.name.clone())),
        }
    }
    out
}

impl<'a> Insertions<'a> {
    pub fn complete(&mut self, symbols: &[(&'a str, &'a [LazySym<'a>], &'a [GsymMeta])]) {
        for source in &mut self.deferred {
            if let Source::Opaque(position, name, lazy) = source
                && let Some((_, syms, meta)) = symbols.iter().find(|(unit, _, _)| unit == name)
            {
                *source = Source::Symbols(*position, syms, meta, *lazy);
            }
        }
    }

    pub fn append(&mut self, names: Vec<Name<'a>>) {
        let start = self.names.len();
        self.names.extend(names);
        push_names(&mut self.parts, start..self.names.len(), 0);
    }
    pub fn materialize_for_link(
        &mut self,
        storage: &'a LinkStorage,
        dsos: &[bald_dynamic::SharedObject<'a>],
        resolution: &bald_resolve_types::Resolution<'_>,
    ) {
        if self.parts.is_empty() && self.deferred.is_empty() {
            return;
        }
        let imported = resolution
            .undefined
            .iter()
            .map(|id| id.index())
            .chain(resolution.undefined_tail..resolution.globals.len())
            .any(|index| {
                let global = &resolution.globals[index];
                let bald_resolve_types::Definition::Dynamic { source, .. } = global.def else {
                    return false;
                };
                // Import types normalize IFUNC to FUNC; consult only the chosen
                // provider, whose original ELF type retains resolver semantics.
                source
                    .dso()
                    .and_then(|id| dsos.get(id.index()))
                    .filter(|dso| dso.has_ifunc_definitions)
                    .and_then(|dso| dso.definition(global.name))
                    .is_some_and(|symbol| symbol.sym_type == bald_elf_types::STT_GNU_IFUNC)
            });
        if !storage.has_ifunc_definitions() && !imported {
            *self = Self::default();
            return;
        }
        self.materialize(storage, dsos);
    }
    fn materialize(&mut self, storage: &'a LinkStorage, dsos: &[bald_dynamic::SharedObject<'a>]) {
        use rayon::prelude::*;
        // Build one name index rather than searching every DSO for every source.
        let mut dso_names = FxHashMap::default();
        for dso in dsos {
            dso_names.entry(dso.name.as_str()).or_insert(dso);
        }
        // Each source's names are its own; build them in parallel and keep
        // them in source order.
        let built: Vec<_> = std::mem::take(&mut self.deferred)
            .into_par_iter()
            .with_max_len(1)
            .filter_map(|source| source_names(storage, source, &dso_names))
            .collect();
        self.names.reserve(built.iter().map(|(names, _)| names.len()).sum());
        for (names, rows) in built {
            let start = self.names.len();
            self.names.extend(names);
            push_names(&mut self.parts, start..self.names.len(), rows);
        }
        self.parts.sort_by_key(|part| match part {
            Part::Object(position, _) => *position,
            Part::Names(range, _) => self.names[range.start].0,
        });
    }
}

/// One source's names and their metadata rows' address (0 unless one member's).
fn source_names<'a>(
    storage: &'a LinkStorage,
    source: Source<'a>,
    dsos: &FxHashMap<&str, &bald_dynamic::SharedObject<'a>>,
) -> Option<(Vec<Name<'a>>, usize)> {
    match source {
        Source::Opaque(..) => None,
        Source::Dso(position, name) => {
            let dso = dsos.get(name.as_str())?;
            let mut symbols: Vec<_> = dso
                .defs
                .iter()
                .map(|(&name, symbol)| (dso.definition_index(symbol), name, Insertion::Defined))
                .chain(
                    dso.refs
                        .iter()
                        .filter(|r| r.kind != bald_dynamic::DsoRefKind::Needed)
                        .map(|r| (r.symbol_index, r.name, kind(true, r.kind == bald_dynamic::DsoRefKind::Weak))),
                )
                .collect();
            symbols.sort_unstable_by_key(|symbol| symbol.0);
            Some((symbols.into_iter().map(|(_, name, kind)| (position, name, kind, None)).collect(), 0))
        }
        Source::Archive(position, name) => Some((
            (storage.archive_symbols(name).into_iter().flatten())
                .map(|name| (position, name, Insertion::Lazy, None))
                .collect(),
            0,
        )),
        Source::Symbols(position, symbols, metadata, lazy) => {
            let mut names = Vec::with_capacity(symbols.len());
            for (index, symbol) in symbols.iter().enumerate() {
                let (name, undefined, weak) = match symbol {
                    LazySym::Def(name) => (*name, false, true),
                    LazySym::StrongDef(name) | LazySym::Common(name) => (*name, false, false),
                    LazySym::StrongUndef(name) => (*name, true, false),
                    LazySym::WeakUndef(name) => (*name, true, true),
                };
                if lazy && undefined {
                    continue;
                }
                let meta = (metadata.len() == symbols.len()).then(|| &metadata[index]);
                names.push((position, name, if lazy { Insertion::Lazy } else { kind(undefined, weak) }, meta));
            }
            Some((names, if metadata.len() == symbols.len() { metadata.as_ptr() as usize } else { 0 }))
        }
    }
}
