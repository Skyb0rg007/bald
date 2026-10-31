use bald_input_cache_patch::{PatchFile, PatchMode, PatchPlan, PatchSec};
use bald_input_patch_spans::{GapCopy, PatchWindow};
use bald_output_patch_validate::{ValidatedPatchOperation, validate_patch_plan};

fn mode(window: bool, zero_to: u64) -> PatchMode {
    if window {
        PatchMode::Window {
            windows: Vec::new().into(),
            zero_to,
        }
    } else {
        PatchMode::Gaps {
            copies: Vec::new(),
            zero_to,
        }
    }
}

fn section(mode: PatchMode, out_off: Option<u64>) -> PatchSec {
    PatchSec {
        out_off,
        size: 8,
        src_off: 0,
        mode,
        sechash_field_off: None,
        new_sechash: 0,
        winhash_field_off: None,
        new_winhash: 0,
    }
}

fn plan(section: PatchSec) -> PatchPlan {
    PatchPlan {
        lld: false,
        repairs: Vec::new(),

        originals: Vec::new(),
        code_rewrites: Vec::new(),
        build_id: None,
        files: vec![PatchFile {
            protected_tails: Vec::new(),
            route_changes: Vec::new(),
            member_drifts: None,
            branches_changed: false,
            symbol_sizes_changed: false,
            path: "input.o".into(),
            data: vec![0x5a; 8].into(),
            input_size: 8,
            secs: vec![section],
            drifted: Vec::new(),
            symsize_commits: Vec::new(),
            note_size_off: 0,
            note_mtime_off: 0,
            note_chash_off: 0,
            entry_mtime_off: 0,
            new_chash: 0,
            new_patch_check: 0,
            additional_checks: Vec::new(),
            key_renames: Vec::new(),
            verified_time: None,
        }],
    }
}

#[test]
fn compact_geometry_is_checked_against_the_actual_contribution() {
    for width in [4, 8] {
        use bald_input_patch_spans::union::{RegularWindows, WindowUnion, WindowView};
        for len in [39 + width, 40 + width, 41 + width] {
            let mut sec = section(
                PatchMode::Window {
                    windows: WindowUnion::Regular(
                        RegularWindows::with_width(8, 16, 3, width, 40 + width).unwrap(),
                    ),
                    zero_to: 0,
                },
                Some(8),
            );
            sec.size = len as u64;
            let mut pending = plan(sec);
            pending.files[0].data = vec![0; len].into();
            let image = vec![0; 8 + len];
            let result = validate_patch_plan(&image, &pending);
            if len < 40 + width {
                assert!(result.is_err());
            } else {
                let (operations, _) = result.unwrap().into_parts();
                let ValidatedPatchOperation::Window(patch) = &operations[0] else {
                    panic!("expected window operation");
                };
                assert!(matches!(patch.relative_windows(), WindowView::Regular(_)));
                assert_eq!(patch.relative_windows().get(2).unwrap().end, 40 + width);
            }
        }
    }
}

#[test]
fn both_modes_validate_output_and_slot_bounds() {
    let map = [0; 16];
    for window in [true, false] {
        let valid = plan(section(mode(window, 0), Some(8)));
        let (operations, _) = validate_patch_plan(&map, &valid).unwrap().into_parts();
        let (output, slot) = match &operations[0] {
            ValidatedPatchOperation::Window(patch) => (patch.output(), patch.slot()),
            ValidatedPatchOperation::Gaps(patch) => (patch.output(), patch.slot()),
            ValidatedPatchOperation::CodeRewrites(_)
            | ValidatedPatchOperation::FieldWrite(_)
            | ValidatedPatchOperation::Resize(_) => panic!("unexpected patch operation"),
        };
        assert_eq!(output.as_range(), 8..16);
        assert_eq!(slot.as_range(), 8..16);

        for (offset, zero_to, message) in [
            (12, 0, "patch output range out of bounds"),
            (8, 12, "patch slot range out of bounds"),
        ] {
            let invalid = plan(section(mode(window, zero_to), Some(offset)));
            let error = validate_patch_plan(&map, &invalid).err().unwrap();
            assert_eq!(error.to_string(), message);
        }
    }
}

#[test]
fn unplaced_sections_do_not_validate_unused_sizes_or_source_offsets() {
    for window in [true, false] {
        let mut unplaced = section(mode(window, u64::MAX), None);
        unplaced.size = u64::MAX;
        unplaced.src_off = usize::MAX;
        let plan = plan(unplaced);
        let (operations, _) = validate_patch_plan(&[], &plan).unwrap().into_parts();
        assert!(operations.is_empty());
    }
}

#[test]
fn gaps_validate_only_the_source_spans_they_copy() {
    let mut window = plan(section(mode(true, 0), Some(0)));
    window.files[0].data = window.files[0].data[..4].to_vec().into();
    assert_eq!(
        validate_patch_plan(&[0; 8], &window)
            .err()
            .unwrap()
            .to_string(),
        "patch input range out of bounds"
    );

    window.files[0].secs[0].mode = PatchMode::Gaps {
        copies: vec![GapCopy {
            input_start: 0,
            input_end: 4,
            output_start: 2,
        }],
        zero_to: 0,
    };
    let (operations, _) = validate_patch_plan(&[0; 8], &window).unwrap().into_parts();
    let ValidatedPatchOperation::Gaps(patch) = &operations[0] else {
        panic!("expected gap patch")
    };
    assert_eq!(patch.copies()[0].output().as_range(), 2..6);
    assert_eq!(patch.copies()[0].input(), &[0x5a; 4]);
}

#[test]
fn both_modes_register_their_destinations_for_overlap_checks() {
    for window in [true, false] {
        let mut plan = plan(section(mode(window, 0), Some(0)));
        plan.files[0].secs.push(section(mode(window, 0), Some(4)));
        let error = validate_patch_plan(&[0; 16], &plan).err().unwrap();
        assert_eq!(error.to_string(), "patch output ranges overlap");
    }
}

#[test]
fn protected_synthetic_tails_need_a_completed_owner_proof() {
    for window in [true, false] {
        let mut pending = plan(section(mode(window, 0), Some(0)));
        pending.files[0]
            .protected_tails
            .push(bald_input_patch_spans::ProtectedTail {
                section: bald_input_types::SectionId::from_usize_unchecked(1),
                offset: 0,
                size: 8,
                capacity: 16,
            });
        assert_eq!(
            validate_patch_plan(&[0; 16], &pending)
                .err()
                .unwrap()
                .to_string(),
            "unproven synthetic code tail"
        );
        pending.files[0].protected_tails.clear();
        assert!(validate_patch_plan(&[0; 16], &pending).is_ok());
    }
}

#[test]
fn window_view_borrows_the_checked_plan_and_rejects_late_invalid_ranges() {
    let len = 16_384;
    let mut sec = section(
        PatchMode::Window {
            windows: (0..1024)
                .map(|i| PatchWindow {
                    start: i * 16 + 3,
                    end: i * 16 + 11,
                })
                .collect(),
            zero_to: 0,
        },
        Some(17),
    );
    sec.size = len as u64;
    let mut pending = plan(sec);
    pending.files[0].data = vec![0x5a; len].into();
    pending.files[0].input_size = len as u64;
    let image = vec![0xa5; 17 + len + 9];
    let (operations, _) = validate_patch_plan(&image, &pending).unwrap().into_parts();
    let ValidatedPatchOperation::Window(patch) = &operations[0] else {
        panic!("expected a window patch");
    };
    assert_eq!(patch.output().as_range(), 17..17 + len);
    let borrowed = patch.relative_windows();
    let bald_input_patch_spans::union::WindowView::Explicit(borrowed) = borrowed else {
        panic!("expected explicit windows")
    };
    drop(operations);
    let PatchMode::Window { windows, .. } = &pending.files[0].secs[0].mode else {
        panic!("expected source windows");
    };
    assert!(std::ptr::eq(
        borrowed.as_ptr(),
        windows.explicit().unwrap().as_ptr()
    ));
    assert_eq!(borrowed.len(), 1024);
    assert_eq!((borrowed[1023].start, borrowed[1023].end), (16371, 16379));
    for (start, end) in [
        (16362, 16379), // Overlap the preceding field, late in a large table.
        (16371, 16370),
        (len, len + 1),
        (usize::MAX, usize::MAX),
    ] {
        let PatchMode::Window { windows, .. } = &mut pending.files[0].secs[0].mode else {
            panic!("expected source windows");
        };
        windows.explicit_mut().unwrap()[1023] = PatchWindow { start, end };
        assert_eq!(
            validate_patch_plan(&image, &pending)
                .err()
                .unwrap()
                .to_string(),
            "patch relocation windows overlap or exceed their section"
        );
    }
    let PatchMode::Window { windows, .. } = &mut pending.files[0].secs[0].mode else {
        panic!("expected source windows");
    };
    windows.explicit_mut().unwrap()[1023] = PatchWindow {
        start: len,
        end: len,
    };
    assert!(validate_patch_plan(&image, &pending).is_ok());
}
