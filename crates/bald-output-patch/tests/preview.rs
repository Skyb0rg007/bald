use bald_input_cache_patch::{FieldWrite, PatchFile, PatchMode, PatchPlan, PatchSec};
use bald_input_patch_relocs::{PatchReloc, RelocTransplant};
use bald_input_patch_spans::union::{RegularWindows, WindowUnion};
use bald_input_patch_spans::{GapCopy, PatchWindow};
use bald_output_io::{OutputMode, OutputTransaction};
use bald_output_patch::preview::Preview;

fn image(big: bool, arm: bool) -> Vec<u8> {
    let mut bytes = vec![0x5a; 0x400];
    bytes[..0x200].fill(0);
    bytes[..7].copy_from_slice(&[0x7f, b'E', b'L', b'F', 2, if big { 2 } else { 1 }, 1]);
    let mut put = |at, width, value| {
        bald_test_support_base::bytes::write_word(&mut bytes, at, width, value, big)
    };
    put(18, 2, if arm { 183 } else { 62 });
    put(40, 8, 64);
    put(58, 2, 64);
    put(60, 2, 3);
    put(62, 2, 2);
    put(128, 4, 1);
    put(132, 4, 1);
    put(136, 8, 6);
    put(152, 8, 0x200);
    put(160, 8, 0x80);
    put(196, 4, 3);
    put(216, 8, 0x100);
    put(224, 8, 7);
    bytes[0x100..0x107].copy_from_slice(b"\0.text\0");
    bytes
}
fn file(mode: PatchMode, size: u64) -> PatchFile {
    PatchFile {
        protected_tails: Vec::new(),
        route_changes: Vec::new(),
        member_drifts: None,
        branches_changed: false,
        symbol_sizes_changed: false,
        path: "edit.o".into(),
        data: (0..24).collect::<Vec<_>>().into(),
        input_size: 24,
        secs: vec![PatchSec {
            out_off: Some(0x200),
            size,
            src_off: 0,
            mode,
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
    }
}
#[test]
fn bounded_reads_match_native_window_gap_and_resize_execution() {
    for (big, arm) in [(false, false), (false, true), (true, true)] {
        for mode in [
            PatchMode::Window {
                windows: vec![
                    PatchWindow { start: 0, end: 4 },
                    PatchWindow { start: 8, end: 12 },
                ]
                .into(),
                zero_to: 32,
            },
            PatchMode::Gaps {
                copies: vec![
                    GapCopy {
                        input_start: 2,
                        input_end: 6,
                        output_start: 0,
                    },
                    GapCopy {
                        input_start: 14,
                        input_end: 18,
                        output_start: 8,
                    },
                ],
                zero_to: 32,
            },
            PatchMode::Resize {
                new_size: 17,
                slot: 32,
                transplants: vec![
                    RelocTransplant {
                        old_offset: 0,
                        new_offset: 8,
                        reloc: PatchReloc::Abs(8),
                    },
                    RelocTransplant {
                        old_offset: 12,
                        new_offset: 0,
                        reloc: PatchReloc::Pc(4),
                    },
                ],
                snapshot_file_off: 0,
                new_rela: Vec::new(),
            },
        ] {
            let original = image(big, arm);
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("out");
            std::fs::write(&path, &original).unwrap();
            let plan = PatchPlan {
                lld: false,
                repairs: Vec::new(),

                originals: vec![FieldWrite {
                    target: bald_input_cache_patch::FieldTarget::Section,
                    output_offset: 0x200,
                    value: 0xfa1e0ff3,
                    width: 4,
                }],
                code_rewrites: Vec::new(),
                files: vec![file(mode, 12)],
                build_id: None,
            };
            let preview = Preview::new(&original, &plan).unwrap();
            let transaction = OutputTransaction::default();
            bald_output_patch::patch_output_mode(&path, &plan, &transaction, OutputMode::Regular)
                .unwrap();
            transaction.commit().unwrap();
            let actual = std::fs::read(&path).unwrap();
            for start in 0x1fe..0x222 {
                for len in 0..=16 {
                    assert_eq!(
                        preview.read(start..start + len).unwrap(),
                        actual[start..start + len],
                        "big={big} arm={arm} start={start} len={len}"
                    );
                }
            }
            assert!(preview.read(original.len()..original.len() + 1).is_none());
            assert!(preview.read(std::ops::Range { start: 4, end: 3 }).is_none());
        }
    }
}

#[test]
fn window_queries_match_native_execution_at_dense_and_empty_boundaries() {
    let size = 65_536;
    let mut dense = Vec::new();
    for start in (0..size).step_by(16) {
        dense.push(PatchWindow {
            start,
            end: start + 8,
        });
        dense.push(PatchWindow {
            start: start + 8,
            end: start + 8,
        });
    }
    for windows in [
        Vec::new(),
        vec![PatchWindow {
            start: 0,
            end: size,
        }],
        dense[..16].to_vec(),
        dense[..17].to_vec(),
        dense,
    ]
    .into_iter()
    .map(WindowUnion::from)
    .chain([
        WindowUnion::Regular(RegularWindows::new(3, 16, 4096, size).unwrap()),
        WindowUnion::Regular(RegularWindows::new(size - 8, 16, 1, size).unwrap()),
        WindowUnion::Regular(RegularWindows::with_width(3, 16, 4096, 4, size).unwrap()),
        WindowUnion::Regular(RegularWindows::with_width(size - 4, 16, 1, 4, size).unwrap()),
    ]) {
        let mut original = image(false, false);
        original.resize(0x200 + size, 0x5a);
        bald_test_support_base::bytes::write_word(&mut original, 160, 8, size as u64, false);
        for (i, byte) in original[0x200..].iter_mut().enumerate() {
            *byte = (i * 29 + 0x5a) as u8;
        }
        let mut patch = file(
            PatchMode::Window {
                windows,
                zero_to: 0,
            },
            size as u64,
        );
        patch.data = (0..size).map(|i| (i * 17) as u8).collect::<Vec<_>>().into();
        patch.input_size = size as u64;
        let plan = PatchPlan {
            lld: false,
            repairs: Vec::new(),
            originals: vec![FieldWrite {
                target: bald_input_cache_patch::FieldTarget::Section,
                output_offset: 0x200,
                value: 0xfa1e0ff3,
                width: 4,
            }],
            code_rewrites: Vec::new(),
            files: vec![patch],
            build_id: None,
        };
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("out");
        std::fs::write(&path, &original).unwrap();
        let transaction = OutputTransaction::default();
        bald_output_patch::patch_output_mode(&path, &plan, &transaction, OutputMode::Regular)
            .unwrap();
        transaction.commit().unwrap();
        let actual = std::fs::read(&path).unwrap();
        for reads in [1, 1024] {
            let preview = Preview::for_reads(&original, &plan, reads).unwrap();
            let mut starts = vec![
                0,
                0x1ff,
                0x200,
                0x201,
                0x207,
                0x208,
                0x20f,
                0x210,
                actual.len(),
            ];
            starts.extend((0..1000).map(|i| 0x200 + (i * 811 % size)));
            for start in starts {
                for count in [0, 1, 4, 8, 9, 16, 31, 256, size] {
                    let end = (start + count).min(actual.len());
                    assert_eq!(
                        preview.read(start..end).unwrap(),
                        actual[start..end],
                        "reads={reads}, start={start}, end={end}"
                    );
                }
            }
        }
    }
}
