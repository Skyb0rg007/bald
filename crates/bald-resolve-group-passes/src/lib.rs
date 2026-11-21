mod deferred;
mod dense;
mod prepared;
pub mod tracking;
use bald_input_name::NameHashKeys;
use bald_input_types::LazySym;
use bald_resolve_extract_types::ExtractionInput;
use bald_resolve_group_growing::{EagerEvent, Reference, SEEN, WEAK_ONLY, note_definition, note_reference};
use bald_resolve_lazy_table::{EntryRef, LazyTable};
use bald_resolve_scan_order::{ScanOrder, Visit};
use deferred::Deferred;
use rustc_hash::{FxHashMap, FxHashSet};
use std::borrow::Cow;
#[derive(Clone, Default)]
pub struct GroupPasses<'link> {
    flags: FxHashMap<Cow<'link, [u8]>, u8>,
    eager: Vec<EagerEvent<'link>>,
    read: usize,
    changed: FxHashSet<(u32, u32)>,
    deferred: Option<Deferred<'link>>,
}

impl<'link> GroupPasses<'link> {
    pub(crate) fn seed<T: ExtractionInput<'link> + Sync, R: Fn(&[u8]) -> Option<&'link [u8]> + Sync>(
        &mut self,
        files: &[T],
        order: &ScanOrder,
        roots: &[bald_script_name::Name],
        keys: Option<&NameHashKeys>,
        rename: &R,
    ) {
        self.flags.extend(roots.iter().map(|root| (Cow::Owned(root.as_bytes().to_vec()), SEEN)));
        self.eager = bald_resolve_group_growing::eager::collect(files, order, keys, rename);
        self.deferred = Some(Deferred::default());
    }

    pub fn allows(&mut self, visit: Visit) -> bool {
        if self.defer_until_rescan(visit) {
            return true;
        }
        while let Some((at, name, kind)) = self.eager.get_mut(self.read) {
            if *at > visit {
                break;
            }
            let (at, name, kind) = (*at, std::mem::take(name).bytes, *kind);
            if kind.note(self.flags.entry(Cow::Borrowed(name)).or_default()) {
                self.changed.insert(at.group_pass());
            }
            self.read += 1;
        }
        let (rank, pass) = visit.group_pass();
        pass == 0 || self.changed.contains(&(rank, pass - 1))
    }

    fn definition(&mut self, name: &'link [u8], weak: bool) {
        note_definition(self.flags.entry(Cow::Borrowed(name)).or_default(), weak);
    }
    fn reference(&mut self, name: &'link [u8], kind: Reference) -> bool {
        note_reference(self.flags.entry(Cow::Borrowed(name)).or_default(), kind)
    }

    pub fn extracted<R: Fn(&[u8]) -> Option<&'link [u8]>>(
        &mut self,
        lazy: &LazyTable,
        visit: Visit,
        symbols: &[LazySym<'link>],
        entries: &[Option<EntryRef<'_>>],
        rename: &R,
    ) {
        if self.defer_extracted(lazy, visit, symbols, entries, rename) {
            return;
        }
        for symbol in symbols {
            if let LazySym::WeakUndef(name) = symbol {
                let name = rename(name).unwrap_or(name);
                self.reference(name, Reference::Weak);
            }
        }
        for (symbol, entry) in symbols.iter().zip(entries) {
            let name = match symbol {
                LazySym::StrongUndef(name) => rename(name).unwrap_or(name),
                LazySym::Common(name) => name,
                LazySym::WeakUndef(_) | LazySym::Def(_) | LazySym::StrongDef(_) => continue,
            };
            if (matches!(symbol, LazySym::Common(_))
                || self.flags.get(name).is_some_and(|flags| flags & WEAK_ONLY != 0)
                || entry.is_none_or(|entry| !entry.definition_state(lazy).is_defined()))
                && self.reference(
                    name,
                    if matches!(symbol, LazySym::Common(_)) { Reference::Common } else { Reference::Strong },
                )
            {
                self.changed.insert(visit.group_pass());
            }
        }
        for symbol in symbols {
            if let LazySym::Def(name) | LazySym::StrongDef(name) = symbol {
                self.definition(name, matches!(symbol, LazySym::Def(_)));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bald_resolve_group_growing::{EagerName, Event};

    #[test]
    fn eager_events_keep_borrowed_input_spellings() {
        let definition = EagerName { bytes: b"definition", confirm: 0 };
        let reference = EagerName { bytes: b"reference", confirm: 0 };
        let pointers = [definition.bytes.as_ptr(), reference.bytes.as_ptr()];
        let mut passes = GroupPasses {
            eager: vec![
                (Visit::default(), definition, Event::StrongDefinition),
                (Visit::default(), reference, Event::StrongReference),
            ],
            ..Default::default()
        };
        assert!(passes.allows(Visit::default()));
        assert_eq!(passes.flags.get_key_value(b"definition".as_slice()).unwrap().0.as_ptr(), pointers[0]);
        assert_eq!(passes.flags.get_key_value(b"reference".as_slice()).unwrap().0.as_ptr(), pointers[1]);
        assert_eq!(passes.read, 2);
        assert!(passes.allows(Visit::default()));
        assert_eq!(passes.flags.len(), 2);
        assert!(passes.eager.iter().all(|(_, name, _)| name.bytes.is_empty()));
    }

    #[test]
    fn repeated_member_names_do_not_grow_tracking() {
        let mut passes = GroupPasses::default();
        let symbols = [LazySym::StrongUndef(b"need"), LazySym::StrongDef(b"provide")];
        let keys = bald_input_name::NameHashContext::default();
        let lazy = bald_resolve_lazy_table::build_lazy_table::<bald_input_types::LoadedFile<'_>>(keys.keys(), &[], &[]);
        for _ in 0..4 {
            passes.extracted(&lazy, Visit::default(), &symbols, &[None, None], &|_| None);
        }
        assert_eq!(passes.flags.len(), 2);
        assert_eq!(passes.changed.len(), 1);
        assert!(passes.flags.keys().all(|name| matches!(name, Cow::Borrowed(_))));
        assert!(!passes.reference(b"need", Reference::Strong));
        assert!(passes.reference(b"different", Reference::Strong));
    }
}
