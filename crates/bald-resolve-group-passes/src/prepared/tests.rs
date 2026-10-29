use crate::{GroupPasses, dense::DensePasses};
use bald_input_name::NameHashContext;
use bald_input_types::LazySym;
use bald_resolve_extract_types::{ExtractionInput, ExtractionView};
use bald_resolve_group_growing::{EagerName, GrowingPasses};
use bald_resolve_scan_order::ScanOrder;
use std::borrow::Cow;

struct Member<'a>(
    &'static str,
    &'a [LazySym<'a>],
    &'a [bald_input_types::GsymMeta],
);

struct Eager<'a>(&'a [LazySym<'a>], &'a [bald_input_types::GsymMeta]);
impl<'a> ExtractionInput<'a> for Eager<'a> {
    fn extraction_view(&self) -> ExtractionView<'_, 'a> {
        ExtractionView::Summary {
            name: "eager",
            data: &[],
            syms: self.0,
            meta: self.1,
            lazy: false,
        }
    }
    fn rank(&self) -> u32 {
        2
    }
}

#[test]
fn seeded_wrapped_references_keep_group_rescans_with_short_metadata() {
    let context = NameHashContext::default();
    let keys = context.keys();
    let symbols = [
        LazySym::StrongUndef(b"foo"),
        LazySym::StrongDef(b"provider"),
    ];
    let metadata = [b"foo".as_slice(), b"provider"].map(|name| bald_input_types::GsymMeta {
        len: name.len() as u32,
        flags: 0,
        h: bald_input_name::name_bytes_hash(name),
        c: bald_input_name::name_confirm(keys, name),
    });
    let lazy = bald_resolve_lazy_table::build_lazy_table::<bald_input_types::LoadedFile<'_>>(
        keys,
        &[],
        &[],
    );
    let rename = |name: &[u8]| (name == b"foo").then_some(b"__wrap_foo".as_slice());
    for length in 0..=metadata.len() {
        let files = [Eager(&symbols, &metadata[..length]), Eager(&[], &[])];
        let order = ScanOrder::new(&files);
        let mut original = GroupPasses::default();
        original.seed(&files, &order, &[], None, &rename);
        let mut cached = GroupPasses::default();
        cached.seed(&files, &order, &[], Some(keys), &rename);
        let mut names = bald_resolve_group_queries::QueryNames::new();
        for name in [b"__wrap_foo".as_slice(), b"provider"] {
            let hash = bald_input_name::name_confirm(keys, name);
            names.insert_unique(hash, (name, hash), |&(_, hash)| hash);
        }
        let mut dense = DensePasses::new(keys, names, cached.eager, &[]);
        let first = order.read(1);
        assert_eq!(original.allows(first), dense.allows(first));
        let next = order.next_visit(0, first);
        assert!(original.allows(next));
        assert!(dense.allows(next));
        original.extracted(&lazy, next, &symbols, &[None, None], &rename);
        dense.extracted(
            &lazy,
            next,
            &symbols,
            &metadata[..length],
            &[None, None],
            &rename,
        );
    }
}
impl<'a> ExtractionInput<'a> for Member<'a> {
    fn extraction_view(&self) -> ExtractionView<'_, 'a> {
        ExtractionView::Summary {
            name: self.0,
            data: &[],
            syms: self.1,
            meta: self.2,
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
    let files = [
        Member("one(a)", &symbols, &[]),
        Member("two(b)", &other, &[]),
    ];
    let order = ScanOrder::new(&files);
    let lazy =
        bald_resolve_lazy_table::build_lazy_table(context.keys(), &files, &[(&[], 0), (&[], 0)]);
    for root in [None, Some("a"), Some("b")] {
        for length in 0..=symbols.len() {
            let roots: Vec<_> = root.into_iter().map(bald_script_name::Name::from).collect();
            let eager = vec![(order.read(0), EagerName::hashed(context.keys(), b"c"), 2)];
            let mut original = GroupPasses {
                eager: eager.clone(),
                ..Default::default()
            };
            original.flags.extend(roots.iter().map(|root| {
                (
                    Cow::Owned(root.as_bytes().to_vec()),
                    bald_resolve_group_growing::SEEN,
                )
            }));
            let mut names = bald_resolve_group_queries::QueryNames::new();
            for name in [b"a".as_slice(), b"b", b"c", b"d"] {
                let hash = bald_input_name::name_confirm(context.keys(), name);
                names.insert_unique(hash, (name, hash), |&(_, hash)| hash);
            }
            let mut dense = DensePasses::new(context.keys(), names, eager, &roots);
            dense.prepare(&files, &|_| None);
            let mut visit = order.read(0);
            for index in 0..12 {
                let member = index % 2;
                visit = order.next_visit(member, visit);
                assert_eq!(original.allows(visit), dense.allows(visit));
                let syms = files[member].1;
                let entries = vec![None; length.min(syms.len())];
                original.extracted(&lazy, visit, syms, &entries, &|_| None);
                dense.extracted_member(&lazy, (member, visit), syms, &[], &entries, &|_| None);
            }
        }
    }
}

#[test]
fn wrapped_undefined_names_grow_dense_and_prepared_passes() {
    let context = NameHashContext::default();
    let keys = context.keys();
    let symbols = [LazySym::StrongUndef(b"foo")];
    let metadata = [bald_input_types::GsymMeta {
        len: 3,
        flags: 0,
        h: bald_input_name::name_bytes_hash(b"foo"),
        c: bald_input_name::name_confirm(keys, b"foo"),
    }];
    let files = [
        Member("one(a)", &symbols, &metadata),
        Member("two(b)", &[], &[]),
    ];
    let lazy = bald_resolve_lazy_table::build_lazy_table(keys, &files, &[(&[], 0), (&[], 0)]);
    let rename = |name: &[u8]| (name == b"foo").then_some(b"__wrap_foo".as_slice());
    let names = bald_resolve_group_queries::collect(&files, &lazy, keys, &rename);
    let order = ScanOrder::new(&files);
    let eager = vec![(order.read(0), EagerName::hashed(keys, b"foo"), 2)];
    let mut growing = GrowingPasses::new(keys, eager.clone(), &[], &lazy);

    let mut dense = DensePasses::new(keys, names, eager, &[]);
    let mut prepared = DensePasses::new(
        keys,
        bald_resolve_group_queries::collect(&files, &lazy, keys, &rename),
        vec![(order.read(0), EagerName::hashed(keys, b"foo"), 2)],
        &[],
    );
    prepared.prepare(&files, &rename);
    let visit = order.read(1);
    assert!(dense.allows(visit));
    assert!(prepared.allows(visit));
    assert!(growing.allows(visit));
    dense.extracted(&lazy, visit, &symbols, &metadata, &[None], &rename);
    growing.extracted(&lazy, visit, &symbols, &metadata, &[None], &rename);
    prepared.extracted_member(&lazy, (0, visit), &symbols, &metadata, &[None], &rename);
    let rescan = order.next_visit(0, visit);
    assert!(dense.allows(rescan));
    assert!(prepared.allows(rescan));
    assert!(growing.allows(rescan));
}
