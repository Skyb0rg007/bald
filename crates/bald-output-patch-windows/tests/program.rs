use bald_input_cache_patch::{PatchFile, PatchMode, PatchPlan, PatchSec};
use bald_input_patch_spans::PatchWindow;
use bald_input_patch_spans::union::{RegularWindows, WindowUnion};
use bald_output_patch_validate::{ValidatedPatchOperation, validate_patch_plan};
use bald_output_patch_windows::{copy_window, parallel_windows};
use bald_test_support_base::bytes::write_word;
use rayon::ThreadPoolBuilder;

fn fixture() -> (Vec<u8>, PatchPlan, Vec<u8>) {
    const SIZE: usize = 128 << 10;
    let mut image = vec![0x7d; 0x400 + 40 * (SIZE + 17) + 0x100];
    image[..0x400].fill(0);
    image[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    let len = image.len();
    for (at, width, value) in [
        (16, 2, 2),
        (18, 2, 62),
        (20, 4, 1),
        (40, 8, 64),
        (52, 2, 64),
        (58, 2, 64),
        (60, 2, 3),
        (62, 2, 2),
        (128, 4, 1),
        (132, 4, 1),
        (136, 8, 6),
        (144, 8, 0x400400),
        (152, 8, 0x400),
        (160, 8, (len - 0x400) as u64),
        (196, 4, 3),
        (216, 8, 0x200),
        (224, 8, 7),
    ] {
        write_word(&mut image, at, width, value, false);
    }
    image[0x200..0x207].copy_from_slice(b"\0.text\0");
    let mut expected = image.clone();
    let mut files = Vec::new();
    for index in 0..40 {
        let at = 0x400 + index * (SIZE + 17);
        let data: Vec<u8> = (0..SIZE)
            .map(|j| ((index * 17 + j * 29) % 251) as u8)
            .collect();
        for (j, &value) in data.iter().enumerate() {
            // Independent byte mask, including both boundary windows and a
            // window crossing the middle of the contribution.
            if j >= 8 && !(SIZE / 2 - 7..SIZE / 2 + 9).contains(&j) && j < SIZE - 8 {
                expected[at + j] = value;
            }
        }
        files.push(PatchFile {
            protected_tails: Vec::new(),
            route_changes: Vec::new(),
            member_drifts: None,
            branches_changed: false,
            symbol_sizes_changed: false,
            path: format!("input-{index}.o"),
            data: data.into(),
            input_size: SIZE as u64,
            secs: vec![PatchSec {
                out_off: Some(at as u64),
                size: SIZE as u64,
                src_off: 0,
                mode: PatchMode::Window {
                    windows: vec![
                        PatchWindow { start: 0, end: 8 },
                        PatchWindow {
                            start: SIZE / 2 - 7,
                            end: SIZE / 2 + 9,
                        },
                        PatchWindow {
                            start: SIZE - 8,
                            end: SIZE,
                        },
                    ]
                    .into(),
                    zero_to: 0,
                },
                sechash_field_off: None,
                new_sechash: 0,
                winhash_field_off: None,
                new_winhash: 0,
            }],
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
        });
    }
    files.reverse(); // Execution must not depend on contribution ordering.
    let plan = PatchPlan {
        lld: false,
        originals: Vec::new(),
        repairs: Vec::new(),
        code_rewrites: Vec::new(),
        files,
        build_id: None,
    };
    (image, plan, expected)
}

#[test]
fn serial_and_parallel_copies_preserve_every_protected_and_surrounding_byte() {
    let (image, plan, expected) = fixture();
    let (operations, _) = validate_patch_plan(&image, &plan).unwrap().into_parts();
    let mut unscheduled = image.clone();
    assert!(!parallel_windows(&mut unscheduled, &operations));
    assert_eq!(unscheduled, image, "do not create an implicit global pool");
    let mut serial = image.clone();
    ThreadPoolBuilder::new()
        .num_threads(1)
        .build()
        .unwrap()
        .install(|| {
            assert!(!parallel_windows(&mut serial, &operations));
        });
    assert_eq!(serial, image, "abstaining must not mutate any bytes");
    for operation in &operations {
        if let ValidatedPatchOperation::Window(patch) = operation {
            copy_window(&mut serial[patch.output().as_range()], patch);
        }
    }
    assert_eq!(serial, expected);
    for threads in [2, 4] {
        let mut actual = image.clone();
        ThreadPoolBuilder::new()
            .num_threads(threads)
            .build()
            .unwrap()
            .install(|| {
                assert!(parallel_windows(&mut actual, &operations));
            });
        assert_eq!(actual, expected, "workers={threads}");
    }
}

#[test]
fn overlaps_short_outputs_mixed_programs_and_slack_fills_abstain_without_mutation() {
    let (image, mut plan, _) = fixture();
    let pool = ThreadPoolBuilder::new().num_threads(4).build().unwrap();
    let (mut operations, _) = validate_patch_plan(&image, &plan).unwrap().into_parts();
    let (duplicate, _) = validate_patch_plan(&image, &plan).unwrap().into_parts();
    operations.extend(duplicate);
    let mut actual = image.clone();
    assert!(!pool.install(|| parallel_windows(&mut actual, &operations)));
    assert_eq!(actual, image);
    drop(operations);
    let (operations, _) = validate_patch_plan(&image, &plan).unwrap().into_parts();
    let mut short = image[..64].to_vec();
    assert!(!pool.install(|| parallel_windows(&mut short, &operations)));
    assert_eq!(short, image[..64]);
    drop(operations);
    let extended = plan.files[0].secs[0].size + 1;
    if let PatchMode::Window { zero_to, .. } = &mut plan.files[0].secs[0].mode {
        *zero_to = extended;
    }
    let (operations, _) = validate_patch_plan(&image, &plan).unwrap().into_parts();
    assert!(!pool.install(|| parallel_windows(&mut actual, &operations)));
    assert_eq!(actual, image);
    drop(operations);
    plan.files[0].secs[0].mode = PatchMode::Gaps {
        copies: Vec::new(),
        zero_to: 0,
    };
    let (operations, _) = validate_patch_plan(&image, &plan).unwrap().into_parts();
    assert!(!pool.install(|| parallel_windows(&mut actual, &operations)));
    assert_eq!(actual, image);
}

#[test]
fn small_unaligned_gaps_match_the_whole_image_oracle_in_serial_and_parallel() {
    for width in [4, 8] {
        let pool = ThreadPoolBuilder::new().num_threads(4).build().unwrap();
        for (gap, compact) in (0..=17).flat_map(|gap| [(gap, false), (gap, true)]) {
            let (image, mut plan, _) = fixture();
            let len = plan.files[0].secs[0].size as usize;
            let mut protected = vec![false; len];
            let windows: Vec<_> = (0..32)
                .map(|i| {
                    let start = 3 + i * (width + gap);
                    protected[start..start + width].fill(true);
                    PatchWindow {
                        start,
                        end: start + width,
                    }
                })
                .collect();
            let mut expected = image.clone();
            for file in &mut plan.files {
                let at = file.secs[0].out_off.unwrap() as usize;
                for (index, &byte) in file.data.iter().enumerate() {
                    if !protected[index] {
                        expected[at + index] = byte;
                    }
                }
                file.secs[0].mode = PatchMode::Window {
                    windows: if compact {
                        WindowUnion::Regular(
                            RegularWindows::with_width(3, width + gap, 32, width, len).unwrap(),
                        )
                    } else {
                        windows.clone().into()
                    },
                    zero_to: 0,
                };
            }
            let (operations, _) = validate_patch_plan(&image, &plan).unwrap().into_parts();
            let mut serial = image.clone();
            for operation in &operations {
                if let ValidatedPatchOperation::Window(patch) = operation {
                    copy_window(&mut serial[patch.output().as_range()], patch);
                }
            }
            assert_eq!(serial, expected, "serial gap={gap}");
            let mut parallel = image.clone();
            assert!(pool.install(|| parallel_windows(&mut parallel, &operations)));
            assert_eq!(parallel, expected, "parallel gap={gap}");
        }
    }
}
