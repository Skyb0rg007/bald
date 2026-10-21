use super::*;
use bald_input_name::NameHashContext;
use bald_input_types::GsymMeta;
use bald_resolve_lazy_table::build_lazy_table;

struct Input<'link> {
    name: &'link str,
    symbols: &'link [LazySym<'link>],
    metadata: &'link [GsymMeta],
    rank: u32,
}
impl<'link> ExtractionInput<'link> for Input<'link> {
    fn extraction_view(&self) -> ExtractionView<'_, 'link> {
        ExtractionView::Summary {
            name: self.name,
            data: &[],
            syms: self.symbols,
            meta: self.metadata,
            lazy: true,
        }
    }
    fn archive_name_len(&self) -> u32 {
        self.name.find('(').unwrap() as u32
    }
    fn rank(&self) -> u32 {
        self.rank
    }
}

#[test]
fn closure_covers_backward_duplicate_and_wrapped_providers_and_whole_archives() {
    use LazySym::{Common, StrongDef, StrongUndef};
    let context = NameHashContext::default();
    let keys = context.keys();
    let symbols = [
        vec![StrongDef(b"helper"), StrongUndef(b"backward")],
        vec![StrongDef(b"extra"), StrongUndef(b"member_need")],
        vec![StrongDef(b"application"), StrongUndef(b"irrelevant")],
        vec![
            StrongDef(b"root"),
            StrongUndef(b"helper"),
            StrongUndef(b"wrap_me"),
            Common(b"common_need"),
        ],
        vec![
            StrongDef(b"backward"),
            StrongDef(b"common_need"),
            StrongUndef(b"helper"),
        ],
        vec![StrongDef(b"helper"), StrongUndef(b"other_need")],
        vec![StrongDef(b"wrap_me"), StrongUndef(b"raw_need")],
        vec![StrongDef(b"__wrap_wrap_me"), StrongUndef(b"wrap_need")],
    ];
    let metadata: Vec<Vec<_>> = symbols
        .iter()
        .map(|symbols| {
            symbols
                .iter()
                .map(|symbol| {
                    let name = match symbol {
                        StrongDef(name) | StrongUndef(name) | Common(name) => name,
                        _ => unreachable!(),
                    };
                    GsymMeta {
                        len: name.len() as u32,
                        flags: 0,
                        h: name_bytes_hash(name),
                        c: name_confirm(keys, name),
                    }
                })
                .collect()
        })
        .collect();
    let names = [
        "old(a)", "old(b)", "app(a)", "one(a)", "two(a)", "alt(a)", "raw(a)", "wrp(a)",
    ];
    let ranks = [2, 2, 4, 6, 6, 8, 10, 12];
    let mut files: Vec<_> = (0..symbols.len())
        .map(|i| Input {
            name: names[i],
            symbols: &symbols[i],
            metadata: &metadata[i],
            rank: ranks[i],
        })
        .collect();
    let lazy_metadata: Vec<_> = metadata
        .iter()
        .zip(&symbols)
        .map(|(meta, symbols)| {
            (
                meta.as_slice(),
                symbols
                    .iter()
                    .filter(|symbol| !matches!(symbol, StrongUndef(_)))
                    .count(),
            )
        })
        .collect();
    let lazy = build_lazy_table(keys, &files, &lazy_metadata);
    let rename = |name: &[u8]| (name == b"wrap_me").then_some(b"__wrap_wrap_me".as_slice());
    let queries = collect(&files, &lazy, keys, &rename);
    let full: FxHashSet<_> = collect_with::<_, _, false>(&files, &lazy, keys, &rename)
        .into_iter()
        .map(|(name, _)| name)
        .collect();
    assert_eq!(full, queries.iter().map(|&(name, _)| name).collect());
    for name in [
        b"helper".as_slice(),
        b"backward",
        b"member_need",
        b"other_need",
        b"wrap_me",
        b"common_need",
        b"raw_need",
        b"wrap_need",
    ] {
        assert!(
            queries
                .find(name_confirm(keys, name), |&(prior, _)| prior == name)
                .is_some(),
            "missing {}",
            String::from_utf8_lossy(name)
        );
    }
    for name in [b"application".as_slice(), b"irrelevant", b"root", b"extra"] {
        assert!(
            !queries
                .find(name_confirm(keys, name), |&(prior, _)| prior == name)
                .is_some()
        );
    }
    // Summaries without cached metadata retain the same closure.
    let cached: FxHashSet<_> = queries.into_iter().map(|(name, _)| name).collect();
    for file in &mut files {
        file.metadata = &[];
    }
    let fallback: FxHashSet<_> = collect(&files, &lazy, keys, &rename)
        .into_iter()
        .map(|(name, _)| name)
        .collect();
    assert_eq!(cached, fallback);
    // Equal ranks confined to one archive do not make a group. Without
    // any repeated rank across archives no group pass can grow.
    for (index, file) in files.iter_mut().enumerate().skip(2) {
        file.rank = 2 * index as u32 + 2;
    }
    let ungrouped = build_lazy_table(keys, &files, &lazy_metadata);
    assert!(collect(&files, &ungrouped, keys, &rename).is_empty());
}

#[test]
fn large_parallel_frontier_matches_depth_first_closure() {
    let context = NameHashContext::default();
    let keys = context.keys();
    let names: Vec<_> = (0..5000).map(|i| format!("name_{i}")).collect();
    let archive_names: Vec<_> = (0..5000).map(|i| format!("lib{i}(a)")).collect();
    let mut symbols: Vec<Vec<_>> = names
        .iter()
        .map(|name| {
            vec![
                LazySym::StrongDef(name.as_bytes()),
                LazySym::StrongUndef(b"terminal"),
            ]
        })
        .collect();
    symbols.push(
        names
            .iter()
            .map(|name| LazySym::StrongUndef(name.as_bytes()))
            .collect(),
    );
    symbols.push(vec![]);
    let metadata: Vec<Vec<_>> = symbols
        .iter()
        .map(|syms| {
            syms.iter()
                .map(|sym| {
                    let name = match sym {
                        LazySym::StrongDef(n) | LazySym::StrongUndef(n) => n,
                        _ => unreachable!(),
                    };
                    GsymMeta {
                        c: name_confirm(keys, name),
                        h: name_bytes_hash(name),
                        len: name.len() as u32,
                        flags: 0,
                    }
                })
                .collect()
        })
        .collect();
    let files: Vec<_> = symbols
        .iter()
        .enumerate()
        .map(|(i, syms)| Input {
            name: if i < 5000 {
                &archive_names[i]
            } else if i == 5000 {
                "one(a)"
            } else {
                "two(a)"
            },
            symbols: syms,
            metadata: &metadata[i],
            rank: if i < 5000 { i as u32 * 2 + 4 } else { 2 },
        })
        .collect();
    let lazy_meta: Vec<_> = metadata
        .iter()
        .enumerate()
        .map(|(i, m)| (m.as_slice(), usize::from(i < 5000)))
        .collect();
    let lazy = build_lazy_table(keys, &files, &lazy_meta);
    let original: FxHashSet<_> = collect_with::<_, _, false>(&files, &lazy, keys, &|_| None)
        .into_iter()
        .map(|(name, _)| name)
        .collect();
    assert_eq!(original.len(), 5001);
    for workers in [1, 4] {
        rayon::ThreadPoolBuilder::new()
            .num_threads(workers)
            .build()
            .unwrap()
            .install(|| {
                let result: FxHashSet<_> = collect(&files, &lazy, keys, &|_| None)
                    .into_iter()
                    .map(|(name, _)| name)
                    .collect();
                assert_eq!(original, result);
            });
    }
}
