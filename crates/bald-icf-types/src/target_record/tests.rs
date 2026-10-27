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
    assert_eq!(std::mem::size_of::<CompactTarget>(), 16);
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
    assert_ne!(first.head, second.head);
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
    assert_ne!(before.head, after.head);
    assert!(after.identity(&new) == view);
    assert_eq!(after.seed(&new), before.seed(&old));
    for i in 0..7 {
        CompactTarget::from_view(Target::Merge(u64::MAX, i, 0), &new);
    }
    let wide = Target::Merge(u64::MAX, u64::MAX, u64::MAX);
    let before = CompactTarget::from_view(wide, &old);
    let after = CompactTarget::from_view(before.identity(&old), &new);
    assert_ne!(before.head, after.head);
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

#[test]
fn inline_boundaries_and_pool_fallback_keep_every_original_bit() {
    let context = TargetContext::new([0, 2, 0, 3, 0]).unwrap();
    let mut views = Vec::new();
    for file in [0, (1 << 28) - 1, 1 << 28, u32::MAX] {
        for item in [0, u32::MAX] {
            let section = InputSectionId::from_u32(file, item);
            views.push(Target::Section(section, u64::MAX));
            views.push(Target::Indirect(
                InputSymbolId::from_usize_unchecked(file as usize, item as usize),
                u64::MAX,
            ));
        }
    }
    for extra in [
        i64::MIN,
        -(1i64 << 27) - 1,
        -(1 << 27),
        -1,
        0,
        (1 << 27) - 1,
        1 << 27,
        i64::MAX,
    ] {
        for namespace in [0, u64::from(u32::MAX), u64::from(u32::MAX) + 1, u64::MAX] {
            views.push(Target::Merge(namespace, u64::MAX, extra as u64));
        }
        views.push(Target::UnmappedMerge(
            InputSectionId::from_u32(3, 2),
            u64::MAX,
            extra as u64,
        ));
    }
    for addend in [
        i64::MIN,
        -(1i64 << 59) - 1,
        -(1 << 59),
        -1,
        0,
        (1 << 59) - 1,
        1 << 59,
        i64::MAX,
    ] {
        let view = Target::Absolute(u64::MAX, addend as u64);
        let record = CompactTarget::from_view(view, &context);
        assert_eq!(
            record.is_wide(),
            !(-(1i64 << 59)..(1i64 << 59)).contains(&addend)
        );
        views.push(view);
    }
    views.push(Target::Cand(
        CandidateId::from_usize_unchecked(u32::MAX as usize),
        u64::MAX,
    ));
    for view in views {
        let record = CompactTarget::from_view(view, &context);
        assert!(record.identity(&context) == view);
        assert_eq!(record.seed(&context), super::static_seed(view));
        match view {
            Target::Cand(id, offset) => assert_eq!(record.candidate(), Some((id, offset))),
            Target::Absolute(..)
            | Target::Global(..)
            | Target::Section(..)
            | Target::Merge(..)
            | Target::UnmappedMerge(..)
            | Target::Indirect(..)
            | Target::Lsda(_) => {
                let pooled = context.store(view);
                assert!(record.same_static(pooled, &context));
                assert!(record.candidate().is_none());
            }
        }
    }
}

#[test]
fn full_width_generated_targets_match_the_original_enum() {
    let context = TargetContext::new([3, 0, 7]).unwrap();
    let mut state = 0xc1f5_280a_d39e_714bu64;
    for i in 0..100_000 {
        state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
        let a = state;
        state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
        let b = state;
        state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
        let c = state;
        let section = InputSectionId::from_u32(a as u32, (a >> 32) as u32);
        let view = match i % 8 {
            0 => Target::Cand(CandidateId::from_usize_unchecked(a as u32 as usize), b),
            1 => Target::Absolute(a, b),
            2 => Target::Global(a as u32, b),
            3 => Target::Section(section, b),
            4 => Target::Merge(a, b, c),
            5 => Target::UnmappedMerge(section, b, c),
            6 => Target::Indirect(
                InputSymbolId::from_usize_unchecked(a as u32 as usize, (a >> 32) as u32 as usize),
                b,
            ),
            _ => Target::Lsda(a),
        };
        let record = CompactTarget::from_view(view, &context);
        let second = CompactTarget::from_view(view, &context);
        assert!(record.identity(&context) == view);
        assert!(record.same_static(second, &context));
        assert_eq!(record.seed(&context), super::static_seed(view));
    }
}
