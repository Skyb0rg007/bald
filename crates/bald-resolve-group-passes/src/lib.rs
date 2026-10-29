mod dense;
mod prepared;
pub mod tracking;
use bald_input_name::NameHashKeys;
use bald_input_types::LazySym;
use bald_resolve_extract_types::ExtractionInput;
use bald_resolve_group_growing::EagerName;
use bald_resolve_lazy_table::{EntryRef, LazyTable};
use bald_resolve_scan_order::{ScanOrder, Visit};
use rustc_hash::FxHashSet;
use std::borrow::Cow;
#[derive(Default)]
struct NativeRanks<'link> {
    weak: FxHashSet<Cow<'link, [u8]>>,
    common: FxHashSet<Cow<'link, [u8]>>,
}
#[derive(Default)]
pub struct GroupPasses<'link> {
    seen: FxHashSet<Cow<'link, [u8]>>,
    weak_only: FxHashSet<Cow<'link, [u8]>>,
    eager: Vec<(Visit, EagerName<'link>, u8)>,
    defined: FxHashSet<Cow<'link, [u8]>>,
    native: Option<Box<NativeRanks<'link>>>,
    read: usize,
    changed: FxHashSet<(u32, u32)>,
}

impl<'link> GroupPasses<'link> {
    pub fn seed<T: ExtractionInput<'link>, R: Fn(&[u8]) -> Option<&'link [u8]>>(
        &mut self,
        files: &[T],
        order: &ScanOrder,
        roots: &[bald_script_name::Name],
        keys: Option<&NameHashKeys>,
        rename: &R,
    ) {
        self.seen.extend(
            roots
                .iter()
                .map(|root| Cow::Owned(root.as_bytes().to_vec())),
        );
        self.eager = bald_resolve_group_growing::eager::collect(files, order, keys, rename);
    }

    pub fn allows(&mut self, visit: Visit) -> bool {
        while let Some((at, name, kind)) = self.eager.get_mut(self.read) {
            if *at > visit {
                break;
            }
            let (at, name, kind) = (*at, std::mem::take(name).bytes, *kind);
            if kind == 2 || kind == 4 {
                self.definition(name, kind == 4);
            } else if self.reference(name, kind) {
                self.changed.insert(at.group_pass());
            }
            self.read += 1;
        }
        let (rank, pass) = visit.group_pass();
        pass == 0 || self.changed.contains(&(rank, pass - 1))
    }

    fn definition(&mut self, name: &'link [u8], weak: bool) {
        if weak {
            if !self.defined.contains(name)
                && !self
                    .native
                    .as_ref()
                    .is_some_and(|ranks| ranks.common.contains(name))
            {
                self.native
                    .get_or_insert_default()
                    .weak
                    .insert(Cow::Borrowed(name));
            }
        } else {
            self.defined.insert(Cow::Borrowed(name));
            if let Some(ranks) = &mut self.native {
                ranks.weak.remove(name);
            }
        }
    }
    fn reference(&mut self, name: &'link [u8], kind: u8) -> bool {
        if self.defined.contains(name)
            || kind != 1
                && self
                    .native
                    .as_ref()
                    .is_some_and(|ranks| ranks.weak.contains(name))
        {
            return false;
        }
        if kind == 1 {
            let ranks = self.native.get_or_insert_default();
            ranks.common.insert(Cow::Borrowed(name));
            if ranks.weak.remove(name) {
                self.seen.insert(Cow::Borrowed(name));
                self.weak_only.remove(name);
                return true;
            }
        }
        let new = self.seen.insert(Cow::Borrowed(name));
        if kind == 3 {
            if new {
                self.weak_only.insert(Cow::Borrowed(name));
            }
            false
        } else {
            new || kind == 0 && self.weak_only.remove(name)
        }
    }

    pub fn extracted<R: Fn(&[u8]) -> Option<&'link [u8]>>(
        &mut self,
        lazy: &LazyTable,
        visit: Visit,
        symbols: &[LazySym<'link>],
        entries: &[Option<EntryRef<'_>>],
        rename: &R,
    ) {
        for symbol in symbols {
            if let LazySym::WeakUndef(name) = symbol {
                let name = rename(name).unwrap_or(name);
                self.reference(name, 3);
            }
        }
        for (symbol, entry) in symbols.iter().zip(entries) {
            let name = match symbol {
                LazySym::StrongUndef(name) => rename(name).unwrap_or(name),
                LazySym::Common(name) => name,
                LazySym::WeakUndef(_) | LazySym::Def(_) | LazySym::StrongDef(_) => continue,
            };
            if (matches!(symbol, LazySym::Common(_))
                || self.weak_only.contains(name)
                || entry.is_none_or(|entry| entry.definition_state(lazy) == 0))
                && self.reference(name, u8::from(matches!(symbol, LazySym::Common(_))))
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

    #[test]
    fn eager_events_keep_borrowed_input_spellings() {
        let definition = EagerName {
            bytes: b"definition",
            confirm: 0,
        };
        let reference = EagerName {
            bytes: b"reference",
            confirm: 0,
        };
        let pointers = [definition.bytes.as_ptr(), reference.bytes.as_ptr()];
        let mut passes = GroupPasses {
            eager: vec![
                (Visit::default(), definition, 2),
                (Visit::default(), reference, 0),
            ],
            ..Default::default()
        };
        assert!(passes.allows(Visit::default()));
        assert_eq!(
            passes
                .defined
                .get(b"definition".as_slice())
                .unwrap()
                .as_ptr(),
            pointers[0]
        );
        assert_eq!(
            passes.seen.get(b"reference".as_slice()).unwrap().as_ptr(),
            pointers[1]
        );
        assert_eq!(passes.read, 2);
        assert!(passes.allows(Visit::default()));
        assert_eq!(passes.defined.len(), 1);
        assert_eq!(passes.seen.len(), 1);
        assert!(
            passes
                .eager
                .iter()
                .all(|(_, name, _)| name.bytes.is_empty())
        );
    }

    #[test]
    fn repeated_member_names_do_not_grow_tracking() {
        let mut passes = GroupPasses::default();
        let symbols = [
            LazySym::StrongUndef(b"need"),
            LazySym::StrongDef(b"provide"),
        ];
        let keys = bald_input_name::NameHashContext::default();
        let lazy = bald_resolve_lazy_table::build_lazy_table::<bald_input_types::LoadedFile<'_>>(
            keys.keys(),
            &[],
            &[],
        );
        for _ in 0..4 {
            passes.extracted(&lazy, Visit::default(), &symbols, &[None, None], &|_| None);
        }
        assert_eq!(passes.seen.len(), 1);
        assert_eq!(passes.defined.len(), 1);
        assert_eq!(passes.changed.len(), 1);
        assert!(
            passes
                .defined
                .iter()
                .chain(&passes.seen)
                .all(|name| matches!(name, Cow::Borrowed(_)))
        );
        assert!(!passes.seen.insert(Cow::Borrowed(b"need")));
        assert!(passes.seen.insert(Cow::Borrowed(b"different")));
    }
}
