use crate::{GroupPasses, dense::DensePasses};
use bald_input_name::NameHashContext;
use bald_input_types::LazySym;
use bald_resolve_extract_types::{ExtractionInput, ExtractionView};
use bald_resolve_scan_order::ScanOrder;
use std::borrow::Cow;

struct Member<'a>(&'static str, &'a [LazySym<'a>]);
impl<'a> ExtractionInput<'a> for Member<'a> {
    fn extraction_view(&self) -> ExtractionView<'_, 'a> {
        ExtractionView::Summary {
            name: self.0,
            data: &[],
            syms: self.1,
            meta: &[],
            lazy: true,
        }
    }
    fn archive_name_len(&self) -> u32 {
        3
    }
    fn rank(&self) -> u32 {
        2
    }
}

#[test]
fn prepared_references_and_definitions_preserve_group_pass_decisions() {
    let context = NameHashContext::default();
    let symbols = [
        LazySym::StrongUndef(b"a"),
        LazySym::Common(b"b"),
        LazySym::StrongDef(b"c"),
        LazySym::Def(b"a"),
        LazySym::WeakUndef(b"ignored"),
        LazySym::StrongUndef(b"d"),
    ];
    let other = [LazySym::StrongDef(b"d"), LazySym::StrongUndef(b"c")];
    let files = [Member("one(a)", &symbols), Member("two(b)", &other)];
    let order = ScanOrder::new(&files);
    let lazy =
        bald_resolve_lazy_table::build_lazy_table(context.keys(), &files, &[(&[], 0), (&[], 0)]);
    for root in [None, Some("a"), Some("b")] {
        for length in 0..=symbols.len() {
            let roots: Vec<_> = root.into_iter().map(str::to_owned).collect();
            let eager = vec![(order.read(0), Cow::Borrowed(b"c".as_slice()), 2)];
            let mut original = GroupPasses {
                eager: eager.clone(),
                ..Default::default()
            };
            original.seen.extend(
                roots
                    .iter()
                    .map(|root| Cow::Owned(root.as_bytes().to_vec())),
            );
            let mut names = bald_resolve_group_queries::QueryNames::new();
            for name in [b"a".as_slice(), b"b", b"c", b"d"] {
                let hash = bald_input_name::name_confirm(context.keys(), name);
                names.insert_unique(hash, (name, hash), |&(_, hash)| hash);
            }
            let mut dense = DensePasses::new(context.keys(), names, eager, &roots);
            dense.prepare(&files);
            let mut visit = order.read(0);
            for index in 0..12 {
                let member = index % 2;
                visit = order.next_visit(member, visit);
                assert_eq!(original.allows(visit), dense.allows(visit));
                let syms = files[member].1;
                let entries = vec![None; length.min(syms.len())];
                original.extracted(&lazy, visit, syms, &entries);
                dense.extracted_member(&lazy, member, visit, syms, &[], &entries);
            }
        }
    }
}
