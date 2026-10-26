use super::NameQueries;
use bald_input_name::{NameHashContext, name_confirm};
use bald_input_types::{GsymMeta, LazySym};
use bald_resolve_extract_types::{ExtractionInput, ExtractionView};
struct Input<'a> {
    syms: &'a [LazySym<'a>],
    meta: &'a [GsymMeta],
    complete: bool,
}
impl<'a> ExtractionInput<'a> for Input<'a> {
    fn extraction_view(&self) -> ExtractionView<'_, 'a> {
        ExtractionView::Summary {
            name: "archive(member)",
            data: &[],
            syms: self.syms,
            meta: self.meta,
            lazy: true,
        }
    }
    fn extraction_queries_complete(&self) -> bool {
        self.complete
    }
}
#[test]
fn all_potential_members_roots_commons_and_wraps_are_included() {
    let context = NameHashContext::default();
    let keys = context.keys();
    let symbols = [
        LazySym::StrongUndef(b"latent"),
        LazySym::StrongUndef(b"wrapped"),
        LazySym::Common(b"common"),
        LazySym::Def(b"definition"),
        LazySym::WeakUndef(b"weak"),
    ];
    let names: [&[u8]; 5] = [b"latent", b"wrapped", b"common", b"definition", b"weak"];
    let metadata: Vec<_> = names
        .iter()
        .map(|n| GsymMeta {
            c: name_confirm(keys, n),
            h: 0,
            len: n.len() as u32,
            flags: 0,
        })
        .collect();
    let files = [Input {
        syms: &symbols,
        meta: &metadata,
        complete: true,
    }];
    let rename = |n: &[u8]| (n == b"wrapped").then_some(b"__wrap_wrapped".as_slice());
    let q = NameQueries::collect(keys, &files, &["root".into()], &rename);
    assert!(q.has_commons());
    assert!(q.may_contain_common(name_confirm(keys, b"common")));
    for n in [
        b"latent".as_slice(),
        b"wrapped",
        b"common",
        b"__wrap_wrapped",
        b"root",
    ] {
        assert!(q.relevant(&GsymMeta {
            c: name_confirm(keys, n),
            h: 0,
            len: n.len() as u32,
            flags: 0
        }));
    }
    let mut version = metadata[3];
    version.flags = GsymMeta::DEFAULT_VERSION;
    assert!(q.relevant(&version));
}
#[test]
fn opaque_or_inconsistent_summaries_conservatively_retain_every_definition() {
    let context = NameHashContext::default();
    let keys = context.keys();
    for (complete, syms) in [
        (false, [].as_slice()),
        (true, [LazySym::StrongUndef(b"missingmeta")].as_slice()),
    ] {
        let files = [Input {
            syms,
            meta: &[],
            complete,
        }];
        let q = NameQueries::collect(keys, &files, &[], &|_| None);
        assert!(q.has_commons());
        for n in 0..100 {
            assert!(q.may_contain_common(n));
            assert!(q.relevant(&GsymMeta {
                c: n,
                h: 0,
                len: 1,
                flags: 0
            }));
        }
    }
}

#[test]
fn common_union_includes_latent_members_without_wrapping_their_spelling() {
    let context = NameHashContext::default();
    let keys = context.keys();
    let names: Vec<_> = (0..257).map(|i| format!("latent_common_{i}")).collect();
    let symbols: Vec<_> = names
        .iter()
        .map(|n| [LazySym::Common(n.as_bytes())])
        .collect();
    let metadata: Vec<_> = names
        .iter()
        .map(|n| {
            [GsymMeta {
                c: name_confirm(keys, n.as_bytes()),
                h: 0,
                len: n.len() as u32,
                flags: 0,
            }]
        })
        .collect();
    let files: Vec<_> = symbols
        .iter()
        .zip(&metadata)
        .map(|(syms, meta)| Input {
            syms,
            meta,
            complete: true,
        })
        .collect();
    for workers in [1, 4] {
        rayon::ThreadPoolBuilder::new()
            .num_threads(workers)
            .build()
            .unwrap()
            .install(|| {
                let q = NameQueries::collect(keys, &files, &[], &|_| Some(b"wrapped"));
                assert!(q.has_commons());
                for n in &names {
                    assert!(q.may_contain_common(name_confirm(keys, n.as_bytes())));
                }
            });
    }
    let q = NameQueries::collect::<Input<'_>, _>(keys, &[], &["root".into()], &|_| None);
    assert!(!q.has_commons());
    assert!(!q.may_contain_common(name_confirm(keys, b"root")));
}
#[test]
fn word_bit_and_fold_boundaries_have_no_false_negatives() {
    let mut a = NameQueries::new();
    let mut b = NameQueries::new();
    let values = [
        0,
        1,
        63,
        64,
        65,
        u32::MAX as u64,
        u64::MAX,
        1 << 63,
        super::MASK as u64,
    ];
    for &v in &values {
        a.insert(v);
        b.insert(v.rotate_left(32));
    }
    for (left, right) in a.words.iter_mut().zip(b.words) {
        *left |= right;
    }
    for v in values.into_iter().flat_map(|v| [v, v.rotate_left(32)]) {
        assert!(a.relevant(&GsymMeta {
            c: v,
            h: 0,
            len: 1,
            flags: 0
        }));
    }
}
