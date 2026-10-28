//! A speculative definition cannot erase GNU's weak-to-strong list growth.
use bald_input_name::{NameHashContext, name_bytes_hash, name_confirm};
use bald_input_types::{GsymMeta, LazySym};
use bald_resolve_extract_types::{ExtractionInput, ExtractionView};
use bald_resolve_group_growing::GrowingPasses;
use bald_resolve_group_passes::GroupPasses;
use bald_resolve_lazy_table::{build_lazy_table, raise_definition_state};
use bald_resolve_scan_order::Visit;

struct Input<'a> {
    symbols: &'a [LazySym<'a>],
    metadata: &'a [GsymMeta],
}
impl<'a> ExtractionInput<'a> for Input<'a> {
    fn extraction_view(&self) -> ExtractionView<'_, 'a> {
        ExtractionView::Summary {
            name: "lib.a(provider)",
            data: &[],
            syms: self.symbols,
            meta: self.metadata,
            lazy: true,
        }
    }
}
fn transition(growing_only: bool) {
    let context = NameHashContext::default();
    let keys = context.keys();
    let symbols = [LazySym::StrongDef(b"hook")];
    let metadata = [GsymMeta {
        h: name_bytes_hash(b"hook"),
        c: name_confirm(keys, b"hook"),
        len: 4,
        flags: 0,
    }];
    let files = [Input {
        symbols: &symbols,
        metadata: &metadata,
    }];
    let lazy = build_lazy_table(keys, &files, &[(&metadata, 1)]);
    let entry = lazy.entry_by_name(keys, b"hook").unwrap();
    let first = Visit::default();
    let next = Visit::from_sweep_key(1u128 << 64).0;
    let weak = [LazySym::WeakUndef(b"hook")];
    let strong = [LazySym::StrongUndef(b"hook")];
    let mut original = GroupPasses::default();
    let mut growing = GrowingPasses::new(keys, Vec::new(), &[], &lazy);
    original.extracted(&lazy, first, &weak, &[None], &|_| None);
    growing.extracted(&lazy, first, &weak, &metadata, &[None], &|_| None);
    assert!(!original.allows(next));
    assert!(!growing.allows(next));
    // The ordered member has not read this provider. Its state may already
    // be raised by another speculative choice, which is replayed separately.
    raise_definition_state(entry.state(&lazy), 3);
    original.extracted(&lazy, first, &strong, &[Some(entry)], &|_| None);
    growing.extracted(&lazy, first, &strong, &metadata, &[Some(entry)], &|_| None);
    if growing_only {
        assert!(growing.allows(next));
    } else {
        assert!(original.allows(next));
    }
}
#[test]
fn original_tracker_preserves_the_weak_to_strong_transition() {
    transition(false);
}
#[test]
fn growing_tracker_preserves_the_weak_to_strong_transition() {
    transition(true);
}

struct GroupInput<'a> {
    name: &'static str,
    symbols: &'a [LazySym<'a>],
    metadata: &'a [GsymMeta],
    lazy: bool,
}
impl<'a> ExtractionInput<'a> for GroupInput<'a> {
    fn extraction_view(&self) -> ExtractionView<'_, 'a> {
        ExtractionView::Summary {
            name: self.name,
            data: &[],
            syms: self.symbols,
            meta: self.metadata,
            lazy: self.lazy,
        }
    }
    fn rank(&self) -> u32 {
        2
    }
    fn archive_name_len(&self) -> u32 {
        self.name.find('(').unwrap_or(0) as u32
    }
}
#[test]
fn dense_prepared_member_actions_preserve_the_transition() {
    use bald_resolve_group_passes::tracking::GroupTracking;
    let context = NameHashContext::default();
    let keys = context.keys();
    let names: Vec<_> = (0..20_000).map(|i| format!("unused_{i}")).collect();
    let mut definitions: Vec<_> = names
        .iter()
        .map(|name| LazySym::StrongDef(name.as_bytes()))
        .collect();
    definitions.push(LazySym::StrongDef(b"hook"));
    let meta = |name: &[u8]| GsymMeta {
        h: name_bytes_hash(name),
        c: name_confirm(keys, name),
        len: name.len() as u32,
        flags: 0,
    };
    let mut definitions_meta: Vec<_> = names.iter().map(|name| meta(name.as_bytes())).collect();
    definitions_meta.push(meta(b"hook"));
    let hook_meta = [meta(b"hook")];
    let weak = [LazySym::WeakUndef(b"hook")];
    let strong = [LazySym::StrongUndef(b"hook")];
    let files = [
        GroupInput {
            name: "main.o",
            symbols: &weak,
            metadata: &hook_meta,
            lazy: false,
        },
        GroupInput {
            name: "first.a(provider)",
            symbols: &definitions,
            metadata: &definitions_meta,
            lazy: true,
        },
        GroupInput {
            name: "second.a(referrer)",
            symbols: &strong,
            metadata: &hook_meta,
            lazy: true,
        },
    ];
    let lazy = build_lazy_table(
        keys,
        &files,
        &[
            (&[], 0),
            (&definitions_meta, definitions.len()),
            (&hook_meta, 0),
        ],
    );
    assert!(lazy.is_partitioned());
    assert!(lazy.order().needs_group_tracking());
    let first = lazy.order().read(2);
    let next = lazy.order().next_visit(1, first);
    let entry = lazy.entry_by_name(keys, b"hook").unwrap();
    let mut tracker = GroupTracking::default();
    tracker.seed(&files, &lazy, &[], keys, &|_| None);
    assert!(tracker.allows(first));
    assert!(!tracker.allows(next));
    raise_definition_state(entry.state(&lazy), 3);
    tracker.extracted(
        &lazy,
        (2, first),
        &strong,
        &hook_meta,
        &[Some(entry)],
        &|_| None,
    );
    assert!(tracker.allows(next));
}
