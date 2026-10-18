use bald_cache_gc_codec::GcPreParts;

#[test]
fn gc_precompute_layout_requires_representable_structure() {
    let empty_offsets = GcPreParts {
        edges: &[],
        offsets: &[],
        referenced: &[],
        rank: &[0],
        pinned: &[],
        fdes: &[],
    };
    assert!(empty_offsets.encode_plan().is_none());

    let mismatched_rank = GcPreParts {
        offsets: &[0],
        rank: &[],
        ..empty_offsets
    };
    assert!(mismatched_rank.encode_plan().is_none());

    let valid = GcPreParts {
        offsets: &[0],
        rank: &[0],
        ..empty_offsets
    }
    .encode_plan()
    .unwrap();
    let mut short = vec![0; valid.encoded_len() - 1];
    assert!(valid.encode_into(&mut short).is_none());
    let mut exact = vec![0; valid.encoded_len()];
    valid.encode_into(&mut exact).unwrap();
    assert!(GcPreParts::decode(&exact, 0, 0).is_some());
}
