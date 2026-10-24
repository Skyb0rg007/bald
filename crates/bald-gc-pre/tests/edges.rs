use bald_gc_edges::{GcEdge, GcEdgeTarget, MergeOffset, edge_words};
use bald_input_types::{SectionId, SymbolId};

#[test]
fn gc_edge_variants_round_trip_without_growing() {
    let global = GcEdge::global_symbol(SymbolId::from_u32(17));
    assert_eq!(global.target(), GcEdgeTarget::Global(17));

    let local = GcEdge::local(SectionId::from_u32(23));
    assert_eq!(local.target(), GcEdgeTarget::Local(SectionId::from_u32(23)));
    assert_eq!(local.merge_parts(), None);

    let merge = GcEdge::merge(SectionId::from_u32(29), MergeOffset(31));
    assert_eq!(merge.target(), GcEdgeTarget::Local(SectionId::from_u32(29)));
    assert_eq!(
        merge.merge_parts(),
        Some((SectionId::from_u32(29), MergeOffset(31)))
    );
    assert_eq!(edge_words(&[merge]), &[merge.word()]);
}
