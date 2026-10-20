//! GNU group passes repeat only after the undefined list grows.
use bald_input_types::LazySym;
use bald_resolve_extract_types::{ExtractionInput, ExtractionView};
use bald_resolve_lazy_table::EntryRef;
use bald_resolve_scan_order::{ScanOrder, Visit};
use rustc_hash::FxHashSet;

#[derive(Default)]
pub struct GroupPasses {
    seen: FxHashSet<Vec<u8>>,
    eager: Vec<(Visit, Vec<u8>, u8)>,
    defined: FxHashSet<Vec<u8>>,
    read: usize,
    changed: FxHashSet<(u32, u32)>,
}

impl GroupPasses {
    pub fn seed<'link, T: ExtractionInput<'link>>(
        &mut self,
        files: &[T],
        order: &ScanOrder,
        roots: &[String],
    ) {
        self.seen
            .extend(roots.iter().map(|root| root.as_bytes().to_vec()));
        for (index, file) in files.iter().enumerate() {
            let mut add =
                |name: &[u8], kind| self.eager.push((order.read(index), name.to_vec(), kind));
            match file.extraction_view() {
                ExtractionView::Object(object) => {
                    for symbol in &object.symbols[object.first_global..] {
                        if !symbol.is_undef() {
                            add(
                                object.sym_name(symbol),
                                if symbol.is_common() { 1 } else { 2 },
                            );
                        } else if symbol.binding() != bald_elf_types::STB_WEAK {
                            add(object.sym_name(symbol), 0);
                        }
                    }
                }
                ExtractionView::Summary {
                    syms, lazy: false, ..
                } => {
                    for symbol in syms {
                        match symbol {
                            LazySym::StrongUndef(name) => add(name, 0),
                            LazySym::Common(name) => add(name, 1),
                            LazySym::Def(name) | LazySym::StrongDef(name) => add(name, 2),
                            _ => {}
                        }
                    }
                }
                ExtractionView::Dso(dso) => {
                    for reference in &dso.refs {
                        add(reference.name, 0);
                    }
                    for &name in dso.defs.keys() {
                        add(name, 2);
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
                self.defined.insert(std::mem::take(name));
            } else if !self.defined.contains(name) && self.seen.insert(std::mem::take(name)) {
                self.changed.insert(at.group_pass());
            }
            self.read += 1;
        }
        let (rank, pass) = visit.group_pass();
        pass == 0 || self.changed.contains(&(rank, pass - 1))
    }

    pub fn extracted(
        &mut self,
        visit: Visit,
        symbols: &[LazySym<'_>],
        entries: &[Option<EntryRef<'_>>],
    ) {
        for (symbol, entry) in symbols.iter().zip(entries) {
            if let LazySym::StrongUndef(name) | LazySym::Common(name) = symbol
                && !self.defined.contains(*name)
                && (matches!(symbol, LazySym::Common(_))
                    || entry.is_none_or(|entry| entry.state_and_members().0 == 0))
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

// Most member references and COMDAT definitions repeat names already seen.
// Check the borrowed spelling before allocating its retained copy.
fn insert_new_name(set: &mut FxHashSet<Vec<u8>>, name: &[u8]) -> bool {
    if set.contains(name) {
        return false;
    }
    set.insert(name.to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_eager_names_transfer_their_allocation() {
        let definition = b"definition".to_vec();
        let reference = b"reference".to_vec();
        let pointers = [definition.as_ptr(), reference.as_ptr()];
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
        assert!(passes.eager.iter().all(|(_, name, _)| name.is_empty()));
    }

    #[test]
    fn repeated_member_names_do_not_grow_tracking() {
        let mut passes = GroupPasses::default();
        let symbols = [
            LazySym::StrongUndef(b"need"),
            LazySym::StrongDef(b"provide"),
        ];
        for _ in 0..4 {
            passes.extracted(Visit::default(), &symbols, &[None, None]);
        }
        assert_eq!(passes.seen.len(), 1);
        assert_eq!(passes.defined.len(), 1);
        assert_eq!(passes.changed.len(), 1);
        assert!(!insert_new_name(&mut passes.seen, b"need"));
        assert!(insert_new_name(&mut passes.seen, b"different"));
    }
}
