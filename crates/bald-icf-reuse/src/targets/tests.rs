use bald_icf_types::target_record::{CompactTarget, TargetContext};
use bald_icf_types::{CandidateId, Target};
use bald_input_types::{InputSectionId, InputSymbolId};

use super::encode;

#[test]
fn encoder_keeps_original_six_word_schema_for_every_kind_and_wide_values() {
    let context = TargetContext::new([0, 2, 0, 3, 0]).unwrap();
    let cases = [
        (
            Target::Cand(CandidateId::from_usize_unchecked(19), u64::MAX),
            [0, 19, u64::MAX, 0, 0, 0],
        ),
        (
            Target::Absolute(u64::MAX, u64::MAX - 2),
            [1, u64::MAX, u64::MAX - 2, 0, 0, 0],
        ),
        (
            Target::Global(u32::MAX, u64::MAX),
            [2, u64::from(u32::MAX), u64::MAX, 0, 0, 0],
        ),
        (
            Target::Section(InputSectionId::from_usize_unchecked(3, 2), u64::MAX),
            [3, 3, 2, u64::MAX, 0, 0],
        ),
        (
            Target::Merge(u64::MAX, u64::MAX - 1, u64::MAX - 2),
            [4, u64::MAX, u64::MAX - 1, u64::MAX - 2, 0, 0],
        ),
        (Target::Lsda(u64::MAX), [5, u64::MAX, 0, 0, 0, 0]),
        (
            Target::Indirect(InputSymbolId::from_usize_unchecked(3, 17), u64::MAX),
            [6, 3, 17, u64::MAX, 0, 0],
        ),
        (
            Target::UnmappedMerge(
                InputSectionId::from_usize_unchecked(3, 2),
                u64::MAX,
                u64::MAX - 2,
            ),
            [7, 3, 2, u64::MAX, u64::MAX - 2, 0],
        ),
        (
            Target::UnmappedMerge(
                InputSectionId::from_usize_unchecked(u32::MAX as usize, u32::MAX as usize),
                u64::MAX,
                u64::MAX - 2,
            ),
            [
                7,
                u64::from(u32::MAX),
                u64::from(u32::MAX),
                u64::MAX,
                u64::MAX - 2,
                0,
            ],
        ),
    ];
    for (view, expected) in cases {
        let first = CompactTarget::from_view(view, &context);
        let second = CompactTarget::from_view(view, &context);
        assert_eq!(encode(first, &context), expected);
        assert_eq!(encode(second, &context), expected);
    }
}

#[test]
fn persisted_original_fields_rebind_instead_of_reusing_ordinal_or_pool_index() {
    let old = TargetContext::new([1, 3]).unwrap();
    let new = TargetContext::new([17, 3]).unwrap();
    let view = Target::UnmappedMerge(
        InputSectionId::from_usize_unchecked(1, 2),
        u64::MAX,
        u64::MAX - 2,
    );
    let before = CompactTarget::from_view(view, &old);
    let wire = encode(before, &old);
    assert_eq!(wire, [7, 1, 2, u64::MAX, u64::MAX - 2, 0]);
    let decoded = Target::UnmappedMerge(
        InputSectionId::from_usize_unchecked(wire[1] as usize, wire[2] as usize),
        wire[3],
        wire[4],
    );
    let after = CompactTarget::from_view(decoded, &new);
    assert!(after.identity(&new) == view);
    assert_eq!(encode(after, &new), wire);
    for value in 0..11 {
        CompactTarget::from_view(Target::Merge(u64::MAX, value, 0), &new);
    }
    let view = Target::Merge(u64::MAX, u64::MAX - 1, u64::MAX - 2);
    let wire = encode(CompactTarget::from_view(view, &old), &old);
    assert_eq!(wire, [4, u64::MAX, u64::MAX - 1, u64::MAX - 2, 0, 0]);
    let decoded = Target::Merge(wire[1], wire[2], wire[3]);
    let after = CompactTarget::from_view(decoded, &new);
    assert!(after.identity(&new) == view);
    assert_eq!(encode(after, &new), wire);
}
