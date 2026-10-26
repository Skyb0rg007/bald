use super::{DEFINED, EagerName, GrowingPasses};
use bald_input_name::{NameHashContext, name_bytes_hash, name_confirm};
use bald_input_types::{GsymMeta, LazySym};
use bald_resolve_extract_types::{ExtractionInput, ExtractionView};
use bald_resolve_lazy_table::{build_lazy_table_query, raise_definition_state};
use bald_resolve_queries::NameQueries;
use bald_resolve_scan_order::Visit;

struct Input<'a> {
    symbols: &'a [LazySym<'a>],
    metadata: &'a [GsymMeta],
}
impl<'a> ExtractionInput<'a> for Input<'a> {
    fn extraction_view(&self) -> ExtractionView<'_, 'a> {
        ExtractionView::Summary {
            name: "archive(member)",
            data: &[],
            syms: self.symbols,
            meta: self.metadata,
            lazy: true,
        }
    }
}

#[test]
fn raised_lazy_states_replace_flags_except_for_common_queries_across_replay() {
    let context = NameHashContext::default();
    let keys = context.keys();
    let unused: Vec<_> = (0..16_384).map(|i| format!("unused_{i}")).collect();
    for common in [false, true] {
        let mut symbols: Vec<_> = unused
            .iter()
            .map(|n| LazySym::StrongDef(n.as_bytes()))
            .collect();
        symbols.extend([
            LazySym::StrongDef(b"provided"),
            LazySym::StrongUndef(b"provided"),
            LazySym::StrongUndef(b"eager_only"),
        ]);
        if common {
            symbols.push(LazySym::Common(b"provided"));
        }
        fn names<'a>(s: &LazySym<'a>) -> &'a [u8] {
            match s {
                LazySym::StrongDef(n)
                | LazySym::StrongUndef(n)
                | LazySym::Common(n)
                | LazySym::WeakUndef(n)
                | LazySym::Def(n) => n,
            }
        }
        let metadata: Vec<_> = symbols
            .iter()
            .map(|s| {
                let n = names(s);
                GsymMeta {
                    h: name_bytes_hash(n),
                    c: name_confirm(keys, n),
                    len: n.len() as u32,
                    flags: 0,
                }
            })
            .collect();
        let files = [Input {
            symbols: &symbols,
            metadata: &metadata,
        }];
        let lazy = build_lazy_table_query(
            keys,
            &files,
            &[(metadata.as_slice(), 16_385)],
            Some(|| Some(NameQueries::collect(keys, &files, &[], &|_| None))),
        );
        assert!(lazy.filters_definitions());
        assert_eq!(lazy.has_common_queries(), common);
        let entries: Vec<_> = symbols
            .iter()
            .map(|s| lazy.entry_by_name(keys, names(s)))
            .collect();
        let visit = Visit::default();
        let next = Visit::from_sweep_key(1u128 << 64).0;
        for _ in 0..2 {
            lazy.reset_states();
            // Match the actual ordered caller: raise definitions before notifying
            // the tracker, and create a new tracker when replay resets states.
            for entry in entries[..16_385].iter().flatten() {
                raise_definition_state(entry.state(&lazy), 3);
            }
            let eager = vec![(visit, EagerName::hashed(keys, b"eager_only"), 2)];
            let mut tracker = GrowingPasses::new(keys, eager, &[], &lazy);
            assert!(tracker.allows(visit));
            tracker.extracted(
                &lazy,
                visit,
                &symbols[..16_385],
                &metadata[..16_385],
                &entries[..16_385],
                &|_| None,
            );
            assert!(!tracker.allows(next));
            let provided = tracker.names.find(name_confirm(keys, b"provided"), |s| {
                s.name.as_ref() == b"provided"
            });
            assert_eq!(provided.map(|s| s.flags), common.then_some(DEFINED));
            tracker.extracted(
                &lazy,
                visit,
                &symbols[16_385..],
                &metadata[16_385..],
                &entries[16_385..],
                &|_| None,
            );
            assert!(!tracker.allows(next));
            assert_eq!(
                tracker
                    .names
                    .find(name_confirm(keys, b"eager_only"), |s| s.name.as_ref()
                        == b"eager_only")
                    .unwrap()
                    .flags,
                DEFINED
            );
        }
    }
}
