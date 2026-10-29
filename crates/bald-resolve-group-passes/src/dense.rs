//! Immutable name lookup plus mutable, dense group-rescan state.
use bald_input_name::{NameHashKeys, name_confirm};
use bald_input_types::{GsymMeta, LazySym};
use bald_resolve_group_growing::{EagerName, SEEN, WEAK_ONLY, note_definition, note_reference};
use bald_resolve_lazy_table::{EntryRef, LazyTable};
use bald_resolve_scan_order::Visit;
use hashbrown::HashTable;
use rayon::prelude::*;
use rustc_hash::FxHashSet;
#[cfg(test)]
use std::borrow::Cow;

struct State<'link> {
    name: &'link [u8],
    hash: u64,
    flags: u8,
}
pub(super) struct DensePasses<'link> {
    keys: &'link NameHashKeys,
    lookup: HashTable<usize>,
    states: Vec<State<'link>>,
    eager: Vec<(Visit, usize, u8)>,
    read: usize,
    changed: FxHashSet<(u32, u32)>,
    prepared: Vec<Option<super::prepared::Actions>>,
}
impl<'link> DensePasses<'link> {
    pub(super) fn new(
        keys: &'link NameHashKeys,
        names: bald_resolve_group_queries::QueryNames<'link>,
        eager: Vec<(Visit, EagerName<'link>, u8)>,
        roots: &[bald_script_name::Name],
    ) -> Self {
        let mut lookup = HashTable::with_capacity(names.len());
        let mut states = Vec::with_capacity(names.len());
        for (name, hash) in names {
            let id = states.len();
            states.push(State {
                name,
                hash,
                flags: 0,
            });
            lookup.insert_unique(hash, id, |&id| states[id].hash);
        }
        let mut result = Self {
            keys,
            lookup,
            states,
            eager: Vec::new(),
            read: 0,
            changed: FxHashSet::default(),
            prepared: Vec::new(),
        };
        for root in roots {
            if let Some(id) = result.find(name_confirm(keys, root.as_bytes()), root.as_bytes()) {
                result.states[id].flags |= SEEN;
            }
        }
        // The caller has already sorted the complete original event stream.
        // Removing irrelevant events here preserves every equal-visit tie.
        let resolve = |(visit, name, kind): (Visit, EagerName<'link>, u8)| {
            result
                .find(name.confirm, name.bytes)
                .map(|id| (visit, id, kind))
        };
        // This lookup only reads the completed name table. Rayon preserves
        // input order when collecting, including events with equal visits.
        // Small lists keep the serial path to avoid scheduling overhead.
        let resolved = if eager.len() >= 16_384 && rayon::current_num_threads() > 1 {
            eager.into_par_iter().filter_map(resolve).collect()
        } else {
            eager.into_iter().filter_map(resolve).collect()
        };
        result.eager = resolved;
        result
    }
    pub(super) fn find(&self, hash: u64, name: &[u8]) -> Option<usize> {
        self.lookup
            .find(hash, |&id| self.states[id].name == name)
            .copied()
    }
    pub(super) fn allows(&mut self, visit: Visit) -> bool {
        while let Some(&(at, id, kind)) = self.eager.get(self.read) {
            if at > visit {
                break;
            }
            let flags = &mut self.states[id].flags;
            if kind == 2 || kind == 4 {
                note_definition(flags, kind == 4);
            } else if note_reference(flags, kind) {
                self.changed.insert(at.group_pass());
            }
            self.read += 1;
        }
        let (rank, pass) = visit.group_pass();
        pass == 0 || self.changed.contains(&(rank, pass - 1))
    }
    pub(super) fn extracted<R: Fn(&[u8]) -> Option<&'link [u8]>>(
        &mut self,
        lazy: &LazyTable,
        visit: Visit,
        symbols: &[LazySym<'link>],
        metadata: &[GsymMeta],
        entries: &[Option<EntryRef<'_>>],
        rename: &R,
    ) {
        let keys = self.keys;
        let hash = |index: usize, name: &[u8]| {
            metadata
                .get(index)
                .map_or_else(|| name_confirm(keys, name), |meta| meta.c)
        };
        for symbol in symbols {
            if let LazySym::WeakUndef(name) = symbol {
                let name = rename(name).unwrap_or(name);
                if let Some(id) = self.find(name_confirm(keys, name), name) {
                    let flags = &mut self.states[id].flags;
                    note_reference(flags, 3);
                }
            }
        }
        for (index, (symbol, entry)) in symbols.iter().zip(entries).enumerate() {
            let (name, renamed) = match symbol {
                LazySym::StrongUndef(name) => {
                    let renamed = rename(name);
                    (renamed.unwrap_or(name), renamed.is_some())
                }
                LazySym::Common(name) => (*name, false),
                LazySym::WeakUndef(_) | LazySym::Def(_) | LazySym::StrongDef(_) => continue,
            };
            let confirm = if renamed {
                name_confirm(keys, name)
            } else {
                hash(index, name)
            };
            if let Some(id) = self.find(confirm, name) {
                let flags = &mut self.states[id].flags;
                let common = matches!(symbol, LazySym::Common(_));
                if (common
                    || *flags & WEAK_ONLY != 0
                    || entry.is_none_or(|entry| entry.definition_state(lazy) == 0))
                    && note_reference(flags, u8::from(common))
                {
                    self.changed.insert(visit.group_pass());
                }
            }
        }
        for (index, symbol) in symbols.iter().enumerate() {
            if let LazySym::Def(name) | LazySym::StrongDef(name) = symbol
                && let Some(id) = self.find(hash(index, name), name)
            {
                note_definition(
                    &mut self.states[id].flags,
                    matches!(symbol, LazySym::Def(_)),
                );
            }
        }
    }

    pub(super) fn prepare<
        T: bald_resolve_extract_types::ExtractionInput<'link>,
        R: Fn(&[u8]) -> Option<&'link [u8]> + Sync,
    >(
        &mut self,
        files: &[T],
        rename: &R,
    ) {
        self.prepared = super::prepared::collect(files, self.keys, self, rename);
    }

    pub(super) fn extracted_member<R: Fn(&[u8]) -> Option<&'link [u8]>>(
        &mut self,
        lazy: &LazyTable,
        (member, visit): (usize, Visit),
        symbols: &[LazySym<'link>],
        metadata: &[GsymMeta],
        entries: &[Option<EntryRef<'_>>],
        rename: &R,
    ) {
        let Some(Some(actions)) = self.prepared.get(member) else {
            self.extracted(lazy, visit, symbols, metadata, entries, rename);
            return;
        };
        for &id in &actions.weak {
            let flags = &mut self.states[id].flags;
            note_reference(flags, 3);
        }
        let mut grew = false;
        for &(id, symbol, common) in &actions.references {
            if let Some(entry) = entries.get(symbol) {
                let flags = &mut self.states[id].flags;
                if (common
                    || *flags & WEAK_ONLY != 0
                    || entry.is_none_or(|entry| entry.definition_state(lazy) == 0))
                    && note_reference(flags, u8::from(common))
                {
                    grew = true;
                }
            }
        }
        if grew {
            self.changed.insert(visit.group_pass());
        }
        for &packed in &actions.definitions {
            note_definition(&mut self.states[packed >> 1].flags, packed & 1 != 0);
        }
    }
}

#[cfg(test)]
mod tests;
