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
        3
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
            queries.contains(name),
            "missing {}",
            String::from_utf8_lossy(name)
        );
    }
    for name in [b"application".as_slice(), b"irrelevant", b"root", b"extra"] {
        assert!(!queries.contains(name));
    }
    // Equal ranks confined to one archive do not make a group. Without
    // any repeated rank across archives no group pass can grow.
    for (index, file) in files.iter_mut().enumerate().skip(2) {
        file.rank = 2 * index as u32 + 2;
    }
    let ungrouped = build_lazy_table(keys, &files, &lazy_metadata);
    assert!(collect(&files, &ungrouped, keys, &rename).is_empty());
}
