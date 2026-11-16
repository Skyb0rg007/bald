use bald_gc_edges::{GcEdge, GcEdgeTarget, edge_words};
use bald_input_types::{SectionId, SymbolId};

#[test]
fn gc_edge_variants_round_trip_without_growing() {
    let global = GcEdge::global_symbol(SymbolId::from_u32(17));
    assert_eq!(global.target(), GcEdgeTarget::Global(17));

    let local = GcEdge::local(SectionId::from_u32(23));
    assert_eq!(local.target(), GcEdgeTarget::Local(SectionId::from_u32(23)));
    assert_eq!(edge_words(&[local, global]), &[local.word(), global.word()]);
    assert_eq!(std::mem::size_of::<GcEdge>(), 4);
}
