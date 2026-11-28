use bald_binary_read::endian::{ByteOrder, Le};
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
    Le::put_at(&mut encoded, 20, 3u32);
    assert!(GcPreParts::decode(&encoded, 1, 0).is_none());
}

#[test]
fn prior_cache_revisions_cannot_replay_the_combined_personality_graph() {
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
    for revision in [0u32, 1, 2, 3, 4, 5, 7, u32::MAX] {
        Le::put_at::<u32>(&mut bytes, 20, revision);
        assert!(GcPreParts::decode(&bytes, 0, 0).is_none());
    }
}

#[test]
fn direct_personalities_and_conditional_dependencies_survive_cached_gc_precompute() {
    let parts = GcPreParts {
        edges: &[],
        offsets: &[0],
        referenced: &[],
        rank: &[0],
        pinned: &[],
        fdes: &[3, 1, 17, 42],
        personalities: &[17, 42],
    };
    let plan = parts.encode_plan().unwrap();
    let mut bytes = vec![0; plan.encoded_len()];
    plan.encode_into(&mut bytes).unwrap();
    assert_eq!(&bytes[20..24], &6u32.to_le_bytes());
    let decoded = GcPreParts::decode(&bytes, 0, 0).unwrap();
    assert_eq!(decoded.personalities, &[17, 42]);
    assert_eq!(decoded.fdes, &[3, 1, 17, 42]);
    bytes.pop();
    assert!(GcPreParts::decode(&bytes, 0, 0).is_none());
}
