use bald_input_types::{InputSectionId, InputSymbolId};

use super::{CompactTarget, TargetBuilder, TargetContext};
use crate::{CandidateId, Target};

fn cases() -> Vec<(Target, u64)> {
    vec![
        (
            Target::Cand(CandidateId::from_usize_unchecked(123), u64::MAX),
            14092058500660421566u64,
        ),
        (
            Target::Absolute(0x1122334455667788, u64::MAX - 2),
            17760638851840679715u64,
        ),
        (Target::Global(u32::MAX, u64::MAX), 12596756981839198540u64),
        (
            Target::Section(InputSectionId::from_usize_unchecked(3, 2), u64::MAX),
            7410110971431343158u64,
        ),
        (
            Target::Merge(31, u64::MAX, u64::MAX - 1),
            2052670125978087545u64,
        ),
        (
            Target::Merge(u64::from(u32::MAX) + 1, u64::MAX, u64::MAX),
            14946260228691693608u64,
        ),
        (
            Target::UnmappedMerge(
                InputSectionId::from_usize_unchecked(3, 2),
                u64::MAX,
                u64::MAX - 2,
            ),
            16821031899124240650u64,
        ),
        (
            Target::UnmappedMerge(
                InputSectionId::from_usize_unchecked(u32::MAX as usize, u32::MAX as usize),
                u64::MAX,
                u64::MAX - 1,
            ),
            17407269484550525839u64,
        ),
        (
            Target::Indirect(
                InputSymbolId::from_usize_unchecked(u32::MAX as usize, u32::MAX as usize),
                u64::MAX,
            ),
            9255218984618080469u64,
        ),
        (Target::Lsda(u64::MAX), 1028001815872769784u64),
        (
            Target::Merge(u64::MAX, u64::from(u32::MAX) + 1, 0),
            17553106648712107254u64,
        ),
    ]
}

#[test]
fn all_full_identities_and_original_seed_literals_survive_storage() {
    let context = TargetContext::new([0, 2, 0, 3, 0]).unwrap();
    let cases = cases();
    let records: Vec<_> = cases
        .iter()
        .map(|&(view, expected)| {
            let record = CompactTarget::from_view(view, &context);
            assert!(record.identity(&context) == view);
            assert_eq!(record.seed(&context), expected);
            record
        })
        .collect();
    for (a, left) in records.iter().enumerate() {
        for (b, right) in records.iter().enumerate() {
            assert_eq!(left.same_static(*right, &context), cases[a].0 == cases[b].0);
        }
    }
    assert!(!records[4].is_wide()); // Full64 offset is ordinary; only namespace narrows.
    assert!(records[5].is_wide());
    assert!(!records[6].is_wide()); // Valid unmapped section has a direct ordinal.
    assert!(records[7].is_wide()); // Arbitrary old invalid static identity is preserved.
    assert_eq!(std::mem::size_of::<CompactTarget>(), 24);
    assert!(!std::mem::needs_drop::<CompactTarget>());
    let mut builder = TargetBuilder::with_capacity(2, &context);
    builder.reserve(cases.len());
    for &(view, _) in &cases {
        builder.push(view);
    }
    for (record, &(view, expected)) in builder.into_vec().iter().zip(&cases) {
        assert!(record.identity(&context) == view);
        assert_eq!(record.seed(&context), expected);
    }
}

#[test]
fn separate_wide_indices_and_concurrent_inserts_use_full_identity() {
    let context = TargetContext::new([]).unwrap();
    let view = Target::Merge(u64::MAX, u64::MAX - 1, u64::MAX - 2);
    let first = CompactTarget::from_view(view, &context);
    let second = CompactTarget::from_view(view, &context);
    assert_ne!(first.first, second.first);
    assert!(first.same_static(second, &context));
    let different = CompactTarget::from_view(
        Target::Merge(u64::MAX, u64::MAX - 2, u64::MAX - 1),
        &context,
    );
    assert!(!first.same_static(different, &context));
    let other_kind = CompactTarget::from_view(
        Target::UnmappedMerge(
            InputSectionId::from_usize_unchecked(0, 0),
            u64::MAX - 1,
            u64::MAX - 2,
        ),
        &context,
    );
    assert!(!first.same_static(other_kind, &context));
    std::thread::scope(|scope| {
        let handles: Vec<_> = (0..4)
            .map(|_| {
                let context = &context;
                scope.spawn(move || {
                    (0..128)
                        .map(|_| CompactTarget::from_view(view, context))
                        .collect::<Vec<_>>()
                })
            })
            .collect();
        for handle in handles {
            for record in handle.join().unwrap() {
                assert!(record.identity(&context) == view);
                assert!(record.same_static(first, &context));
                assert_eq!(record.seed(&context), first.seed(&context));
            }
        }
    });
}

#[test]
fn original_fields_rebind_to_new_section_ordinals_and_pool_indices() {
    let old = TargetContext::new([1, 3]).unwrap();
    let new = TargetContext::new([17, 3]).unwrap();
    let view = Target::UnmappedMerge(
        InputSectionId::from_usize_unchecked(1, 2),
        u64::MAX,
        u64::MAX - 2,
    );
    let before = CompactTarget::from_view(view, &old);
    let after = CompactTarget::from_view(before.identity(&old), &new);
    assert_ne!(before.aux, after.aux);
    assert!(after.identity(&new) == view);
    assert_eq!(after.seed(&new), before.seed(&old));
    for i in 0..7 {
        CompactTarget::from_view(Target::Merge(u64::MAX, i, 0), &new);
    }
    let wide = Target::Merge(u64::MAX, u64::MAX, u64::MAX);
    let before = CompactTarget::from_view(wide, &old);
    let after = CompactTarget::from_view(before.identity(&old), &new);
    assert_ne!(before.first, after.first);
    assert!(after.identity(&new) == wide);
    assert_eq!(after.seed(&new), before.seed(&old));
}

#[test]
fn section_ordinal_inverse_respects_empty_files_and_u32_bound() {
    let counts = [0, 2, 0, 3, 0];
    let context = TargetContext::new(counts).unwrap();
    for (file, count) in counts.into_iter().enumerate() {
        for section in 0..count {
            let id = InputSectionId::from_usize_unchecked(file, section);
            assert_eq!(context.section(context.ordinal(id).unwrap()), id);
        }
    }
    let bound = TargetContext::new([u32::MAX as usize]).unwrap();
    let last = InputSectionId::from_usize_unchecked(0, (u32::MAX - 1) as usize);
    assert_eq!(bound.ordinal(last), Some(u32::MAX - 1));
    assert_eq!(bound.section(u32::MAX - 1), last);
    assert!(TargetContext::new([u32::MAX as usize, 1]).is_none());
}
