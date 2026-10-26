//! GNU group passes repeat only after the undefined list grows.
mod dense;
mod prepared;
pub mod tracking;
use bald_input_name::{NameHashKeys, name_confirm};
use bald_input_types::LazySym;
use bald_resolve_extract_types::{ExtractionInput, ExtractionView};
use bald_resolve_lazy_table::{EntryRef, LazyTable};
use bald_resolve_scan_order::{ScanOrder, Visit};
use rustc_hash::FxHashSet;
use std::borrow::Cow;

// The borrowed name plus its cached identity fits the former Cow's space.
#[derive(Clone, Copy, Default)]
struct EagerName<'link> {
    bytes: &'link [u8],
    confirm: u64,
}

#[cfg(test)]
impl<'link> EagerName<'link> {
    fn hashed(keys: &NameHashKeys, bytes: &'link [u8]) -> Self {
        Self {
            bytes,
            confirm: name_confirm(keys, bytes),
        }
    }
}

#[derive(Default)]
pub struct GroupPasses<'link> {
    seen: FxHashSet<Cow<'link, [u8]>>,
    eager: Vec<(Visit, EagerName<'link>, u8)>,
    defined: FxHashSet<Cow<'link, [u8]>>,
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
        for (index, file) in files.iter().enumerate() {
            let mut add = |name: &'link [u8], kind, cached: Option<u64>| {
                let renamed = if kind == 0 || kind == 3 {
                    rename(name)
                } else {
                    None
                };
                let name = renamed.unwrap_or(name);
                let confirm = keys.map_or(0, |keys| {
                    cached
                        .filter(|_| renamed.is_none())
                        .unwrap_or_else(|| name_confirm(keys, name))
                });
                self.eager.push((
                    order.read(index),
                    EagerName {
                        bytes: name,
                        confirm,
                    },
                    kind,
                ))
            };
            match file.extraction_view() {
                ExtractionView::Object(object) => {
                    for (index, symbol) in
                        object.symbols.iter().enumerate().skip(object.first_global)
                    {
                        let (name, cached) = match keys {
                            Some(keys) => {
                                let (name, _, confirm) = object.sym_name_hashed2_at(keys, index);
                                (name, Some(confirm))
                            }
                            None => (object.sym_name(symbol), None),
                        };
                        let kind = if symbol.is_undef() {
                            if symbol.binding() == bald_elf_types::STB_WEAK {
                                3
                            } else {
                                0
                            }
                        } else {
                            if symbol.is_common() { 1 } else { 2 }
                        };
                        add(name, kind, cached);
                    }
                }
                ExtractionView::Summary {
                    syms,
                    meta,
                    lazy: false,
                    ..
                } => {
                    for (index, symbol) in syms.iter().enumerate() {
                        let cached = meta.get(index).map(|meta| meta.c);
                        match symbol {
                            LazySym::StrongUndef(name) => add(name, 0, cached),
                            LazySym::WeakUndef(name) => add(name, 3, cached),
                            LazySym::Common(name) => add(name, 1, cached),
                            LazySym::Def(name) | LazySym::StrongDef(name) => add(name, 2, cached),
                        }
                    }
                }
                ExtractionView::Dso(dso) => {
                    for reference in &dso.refs {
                        add(
                            reference.name,
                            if reference.kind == bald_dynamic::DsoRefKind::Strong {
                                0
                            } else {
                                3
                            },
                            None,
                        );
                    }
                    for &name in dso.defs.keys() {
                        add(name, 2, None);
                    }
                }
                ExtractionView::Summary { lazy: true, .. } => {}
            }
        }
        self.eager.sort_unstable_by_key(|(visit, _, _)| *visit);
    }

    pub fn allows(&mut self, visit: Visit) -> bool {
        while let Some((at, name, kind)) = self.eager.get_mut(self.read) {
            if *at > visit {
                break;
            }
            if *kind == 2 {
                self.defined
                    .insert(Cow::Borrowed(std::mem::take(name).bytes));
            } else if !self.defined.contains(name.bytes)
                && self.seen.insert(Cow::Borrowed(std::mem::take(name).bytes))
                && *kind != 3
            {
                self.changed.insert(at.group_pass());
            }
            self.read += 1;
        }
        let (rank, pass) = visit.group_pass();
        pass == 0 || self.changed.contains(&(rank, pass - 1))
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
                insert_new_name(&mut self.seen, rename(name).unwrap_or(name));
            }
        }
        for (symbol, entry) in symbols.iter().zip(entries) {
            let name = match symbol {
                LazySym::StrongUndef(name) => rename(name).unwrap_or(name),
                LazySym::Common(name) => name,
                _ => continue,
            };
            if !self.defined.contains(name)
                && (matches!(symbol, LazySym::Common(_))
                    || entry.is_none_or(|entry| entry.definition_state(lazy) == 0))
                && insert_new_name(&mut self.seen, name)
            {
                self.changed.insert(visit.group_pass());
            }
        }
        for symbol in symbols {
            if let LazySym::Def(name) | LazySym::StrongDef(name) = symbol {
                insert_new_name(&mut self.defined, name);
            }
        }
    }
}

// Input spellings remain immutable and mapped for the extraction's lifetime.
fn insert_new_name<'link>(set: &mut FxHashSet<Cow<'link, [u8]>>, name: &'link [u8]) -> bool {
    set.insert(Cow::Borrowed(name))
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
        assert!(!insert_new_name(&mut passes.seen, b"need"));
        assert!(insert_new_name(&mut passes.seen, b"different"));
    }
}
