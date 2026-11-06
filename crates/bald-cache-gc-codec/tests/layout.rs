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
        personalities: &[],
    };
    assert!(empty_offsets.encode_plan().is_none());

    let mismatched_rank = GcPreParts { offsets: &[0], rank: &[], ..empty_offsets };
    assert!(mismatched_rank.encode_plan().is_none());

    let valid = GcPreParts { offsets: &[0], rank: &[0], ..empty_offsets }.encode_plan().unwrap();
    let mut short = vec![0; valid.encoded_len() - 1];
    assert!(valid.encode_into(&mut short).is_none());
    let mut exact = vec![0; valid.encoded_len()];
    valid.encode_into(&mut exact).unwrap();
    assert!(GcPreParts::decode(&exact, 0, 0).is_some());
}

#[test]
fn earlier_graphs_without_note_edges_are_recomputed_instead_of_reused() {
    let plan = GcPreParts {
        edges: &[1],
        offsets: &[0, 1],
        referenced: &[],
        rank: &[0],
        pinned: &[0],
        fdes: &[],
        personalities: &[],
    }
    .encode_plan()
    .unwrap();
    let mut encoded = vec![0; plan.encoded_len()];
    plan.encode_into(&mut encoded).unwrap();
    assert!(GcPreParts::decode(&encoded, 1, 0).is_some());
    // The previous encoder left this word reserved and zero in cache blobs.
    encoded[20..24].fill(0);
    assert!(GcPreParts::decode(&encoded, 1, 0).is_none());
    encoded[20..24].copy_from_slice(&4u32.to_le_bytes());
    assert!(GcPreParts::decode(&encoded, 1, 0).is_none());
}

#[test]
fn pre_note_edge_cache_revisions_cannot_replay_an_incomplete_graph() {
    let parts = GcPreParts {
        edges: &[],
        offsets: &[0],
        referenced: &[],
        rank: &[0],
        pinned: &[],
        fdes: &[],
        personalities: &[],
    };
    let plan = parts.encode_plan().unwrap();
    let mut bytes = vec![0; plan.encoded_len()];
    plan.encode_into(&mut bytes).unwrap();
    assert!(GcPreParts::decode(&bytes, 0, 0).is_some());
    for revision in [0u32, 1, 2, 4, u32::MAX] {
        bytes[20..24].copy_from_slice(&revision.to_le_bytes());
        assert!(GcPreParts::decode(&bytes, 0, 0).is_none());
    }
}

#[test]
fn direct_personalities_survive_cached_gc_precompute() {
    let parts = GcPreParts {
        edges: &[],
        offsets: &[0],
        referenced: &[],
        rank: &[0],
        pinned: &[],
        fdes: &[],
        personalities: &[17, 42],
    };
    let plan = parts.encode_plan().unwrap();
    let mut bytes = vec![0; plan.encoded_len()];
    plan.encode_into(&mut bytes).unwrap();
    assert_eq!(GcPreParts::decode(&bytes, 0, 0).unwrap().personalities, &[17, 42]);
    bytes.pop();
    assert!(GcPreParts::decode(&bytes, 0, 0).is_none());
}
