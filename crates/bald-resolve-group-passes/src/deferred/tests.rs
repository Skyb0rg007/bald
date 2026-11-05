use super::*;
use bald_input_name::{NameHashContext, name_bytes_hash, name_confirm};
use bald_input_types::GsymMeta;
use bald_resolve_extract_types::{ExtractionInput, ExtractionView};
use bald_resolve_group_growing::EagerName;
use bald_resolve_scan_order::ScanOrder;

struct Input<'link>(u32, &'link [LazySym<'link>], &'link [GsymMeta]);
impl<'link> ExtractionInput<'link> for Input<'link> {
    fn extraction_view(&self) -> ExtractionView<'_, 'link> {
        ExtractionView::Summary { name: "one(member)", data: &[], syms: self.1, meta: self.2, lazy: true }
    }
    fn archive_name_len(&self) -> u32 {
        3
    }
    fn rank(&self) -> u32 {
        self.0
    }
}

#[test]
fn first_rescan_replays_operational_frontiers_and_original_lazy_states() {
    let keys = NameHashContext::default();
    let metadata: Vec<_> = [b"w".as_slice(), b"z"]
        .into_iter()
        .map(|name| GsymMeta {
            len: name.len() as u32,
            flags: 0,
            h: name_bytes_hash(name),
            c: name_confirm(keys.keys(), name),
        })
        .collect();
    let files = [Input(2, &[LazySym::StrongDef(b"w"), LazySym::StrongDef(b"z")], &metadata), Input(4, &[], &[])];
    let order = ScanOrder::new(&files);
    let lazy = bald_resolve_lazy_table::build_lazy_table(keys.keys(), &files, &[(metadata.as_slice(), 2), (&[], 0)]);
    let w = lazy.entry_by_name(keys.keys(), b"w").unwrap();
    let z = lazy.entry_by_name(keys.keys(), b"z").unwrap();
    w.raise_definition(&lazy, bald_resolve_lazy_table::Definition::Common);
    let eager = vec![
        (order.read(1), EagerName { bytes: b"a", confirm: 0 }, Event::StrongDefinition),
        (order.read(1), EagerName { bytes: b"w", confirm: 0 }, Event::WeakReference),
    ];
    let mut immediate = GroupPasses { eager: eager.clone(), ..Default::default() };
    let mut deferred = GroupPasses { eager, deferred: Some(Deferred::default()), ..Default::default() };
    // An eager frontier advances even when this visit extracts nothing. A
    // later codegen drain can then ask about an earlier original rank.
    for visit in [order.read(1), order.read(0)] {
        assert_eq!(immediate.allows(visit), deferred.allows(visit));
    }
    let symbols = [
        LazySym::StrongUndef(b"a"),
        LazySym::StrongUndef(b"w"),
        LazySym::StrongUndef(b"z"),
        LazySym::WeakUndef(b"common"),
        LazySym::Common(b"common"),
        LazySym::Def(b"weak"),
    ];
    let entries = [None, Some(w), Some(z), None, None, None];
    immediate.extracted(&lazy, order.read(0), &symbols, &entries, &|_| None);
    deferred.extracted(&lazy, order.read(0), &symbols, &entries, &|_| None);
    assert!(deferred.flags.is_empty());
    assert_eq!(deferred.read, 0);
    // A state settled after extraction must not retroactively suppress the
    // earlier z reference. The already-settled w still promotes weak demand.
    z.raise_definition(&lazy, bald_resolve_lazy_table::Definition::Common);
    let rescan = order.read(0).next_group_pass();
    assert_eq!(immediate.allows(rescan), deferred.allows(rescan));
    assert!(deferred.deferred.is_none());
    assert_eq!(immediate.flags, deferred.flags);
    assert_eq!(immediate.changed, deferred.changed);
    assert_eq!(immediate.read, deferred.read);
    assert!(deferred.changed.contains(&order.read(0).group_pass()));
}
