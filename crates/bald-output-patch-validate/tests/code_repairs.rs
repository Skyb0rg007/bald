use bald_input_cache_patch::{
    BuildIdDescriptor, FieldWrite, PatchFile, PatchMode, PatchPlan, PatchSec,
};
use bald_input_patch_relocs::{PatchReloc, RelocTransplant};
use bald_output_patch_validate::{ValidatedPatchOperation, validate_patch_plan};

fn image(big: bool) -> Vec<u8> {
    let mut bytes = vec![0; 0x220];
    bytes[..7].copy_from_slice(&[0x7f, b'E', b'L', b'F', 2, if big { 2 } else { 1 }, 1]);
    let mut put = |at, width, value| {
        bald_test_support_base::bytes::write_word(&mut bytes, at, width, value, big)
    };
    put(18, 2, if big { 183 } else { 62 });
    put(40, 8, 64);
    put(58, 2, 64);
    put(60, 2, 2);
    put(128 + 4, 4, 1);
    put(128 + 8, 8, 6);
    put(128 + 24, 8, 0x200);
    put(128 + 32, 8, 0x20);
    bytes
}

fn empty_plan() -> PatchPlan {
    PatchPlan {
        lld: false,
        repairs: Vec::new(),

        originals: Vec::new(),
        code_rewrites: Vec::new(),
        files: Vec::new(),
        build_id: None,
    }
}

fn transplant(map: &[u8], originals: &[FieldWrite], reloc: PatchReloc) -> Vec<u8> {
    transplant_to(map, originals, reloc, 8)
}
fn transplant_to(
    map: &[u8],
    originals: &[FieldWrite],
    reloc: PatchReloc,
    new_offset: u32,
) -> Vec<u8> {
    transplant_from(map, originals, reloc, new_offset, vec![0; 16]).unwrap()
}
fn transplant_from(
    map: &[u8],
    originals: &[FieldWrite],
    reloc: PatchReloc,
    new_offset: u32,
    input: Vec<u8>,
) -> anyhow::Result<Vec<u8>> {
    let mut map = map.to_vec();
    // Resize patches require a named .text slot, as a real incremental output has.
    let names = b"\0.text\0.shstrtab\0";
    let names_offset = map.len();
    map.extend(names);
    let big = map[5] == 2;
    let mut put = |at, width, value| {
        bald_test_support_base::bytes::write_word(&mut map, at, width, value, big)
    };
    put(60, 2, 3);
    put(62, 2, 2);
    put(128, 4, 1);
    put(192, 4, 7);
    put(196, 4, 3);
    put(192 + 24, 8, names_offset as u64);
    put(192 + 32, 8, names.len() as u64);
    let mut plan = empty_plan();
    plan.originals = originals.to_vec();
    plan.files.push(PatchFile {
        protected_tails: Vec::new(),
        route_changes: Vec::new(),
        member_drifts: None,
        branches_changed: false,
        symbol_sizes_changed: false,
        path: "input.o".into(),
        data: input.into(),
        input_size: 16,
        secs: vec![PatchSec {
            out_off: Some(0x200),
            size: 32,
            src_off: 0,
            mode: PatchMode::Resize {
                new_size: 16,
                slot: 32,
                transplants: vec![RelocTransplant {
                    old_offset: 0,
                    new_offset,
                    reloc,
                }],
                snapshot_file_off: 0,
                new_rela: Vec::new(),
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
    let (operations, _) = validate_patch_plan(&map, &plan)?.into_parts();
    Ok(operations
        .iter()
        .find_map(|operation| match operation {
            ValidatedPatchOperation::Resize(patch) => Some(patch.writes()[0].bytes().to_vec()),
            ValidatedPatchOperation::CodeRewrites(_)
            | ValidatedPatchOperation::Window(_)
            | ValidatedPatchOperation::Gaps(_)
            | ValidatedPatchOperation::FieldWrite(_) => None,
        })
        .expect("missing resize operation"))
}

#[test]
fn moved_fields_read_original_landing_pads_including_adjacent_bytes() {
    for big in [false, true] {
        let mut map = image(big);
        let raw = if big {
            [0x5f, 0x24, 0x03, 0xd5, 0x11, 0x22, 0x33, 0x44]
        } else {
            [0xf3, 0x0f, 0x1e, 0xfa, 0x44, 0x33, 0x22, 0x11]
        };
        map[0x200..0x208].copy_from_slice(&raw);
        map[0x200..0x204].copy_from_slice(if big {
            &[0x1f, 0x20, 0x03, 0xd5]
        } else {
            &[0x0f, 0x1f, 0x40, 0]
        });
        let original = FieldWrite {
            target: bald_input_cache_patch::FieldTarget::Section,
            output_offset: 0x200,
            value: u64::from(u32::from_le_bytes(raw[..4].try_into().unwrap())),
            width: 4,
        };
        let copied = transplant(&map, &[original], PatchReloc::Abs(8));
        assert_eq!(copied.as_slice(), raw);
        let moved = transplant(&map, &[original], PatchReloc::Pc(8));
        let value = if big {
            i64::from_be_bytes(raw)
        } else {
            i64::from_le_bytes(raw)
        }
        .wrapping_sub(8);
        assert_eq!(
            moved.as_slice(),
            if big {
                value.to_be_bytes()
            } else {
                value.to_le_bytes()
            }
        );
        assert_ne!(transplant(&map, &[], PatchReloc::Abs(8)), raw);
    }
}

#[test]
fn original_and_final_writes_are_ordered_and_build_id_never_overlaps() {
    let map = image(false);
    let mut plan = PatchPlan {
        lld: false,
        repairs: Vec::new(),

        originals: vec![FieldWrite {
            target: bald_input_cache_patch::FieldTarget::Section,
            output_offset: 0x200,
            value: 0xfa1e0ff3,
            width: 4,
        }],
        code_rewrites: vec![std::sync::Arc::new(bald_code_rewrite::LandingPads {
            sites: vec![(0x200, true)],
            kind: bald_code_rewrite::Kind::X64,
            observed: std::sync::OnceLock::new(),
        })],
        files: Vec::new(),
        build_id: None,
    };
    let (operations, _) = validate_patch_plan(&map, &plan).unwrap().into_parts();
    assert_eq!(operations.len(), 2);
    let ValidatedPatchOperation::FieldWrite(write) = &operations[0] else {
        panic!("missing original")
    };
    assert_eq!(write.bytes(), [0xf3, 0x0f, 0x1e, 0xfa]);
    assert!(matches!(
        operations[1],
        ValidatedPatchOperation::CodeRewrites(_)
    ));
    plan.build_id = Some(BuildIdDescriptor {
        output_offset: 0x202,
        len: 4,
    });
    assert!(validate_patch_plan(&map, &plan).is_err());
}

#[test]
fn untrusted_repairs_cannot_overlap_or_leave_executable_sections() {
    let map = image(false);
    for writes in [
        vec![FieldWrite {
            target: bald_input_cache_patch::FieldTarget::Section,
            output_offset: 0x100,
            value: 0,
            width: 4,
        }],
        vec![FieldWrite {
            target: bald_input_cache_patch::FieldTarget::Section,
            output_offset: 0x21e,
            value: 0,
            width: 4,
        }],
        vec![FieldWrite {
            target: bald_input_cache_patch::FieldTarget::Section,
            output_offset: 0x200,
            value: 0,
            width: 9,
        }],
        vec![FieldWrite {
            target: bald_input_cache_patch::FieldTarget::Section,
            output_offset: 0x200,
            value: 0,
            width: 0,
        }],
        vec![
            FieldWrite {
                target: bald_input_cache_patch::FieldTarget::Section,
                output_offset: 0x200,
                value: 0,
                width: 4,
            },
            FieldWrite {
                target: bald_input_cache_patch::FieldTarget::Section,
                output_offset: 0x203,
                value: 0,
                width: 4,
            },
        ],
    ] {
        let plan = PatchPlan {
            lld: false,
            repairs: writes,
            ..empty_plan()
        };
        assert!(validate_patch_plan(&map, &plan).is_err());
    }
}

#[test]
fn instruction_repairs_cannot_overwrite_any_byte_of_a_loader_field() {
    let mut map = image(false);
    map.resize(0x300, 0);
    let mut put = |at: usize, value: u64| map[at..at + 8].copy_from_slice(&value.to_le_bytes());
    put(144, 0x400200); // code's virtual address
    put(192 + 4, 6); // SHT_DYNAMIC; the high flags bytes are set separately
    put(192 + 8, 2);
    put(192 + 24, 0x280);
    put(192 + 32, 32);
    put(256 + 4, 4);
    put(256 + 8, 2);
    put(256 + 24, 0x2a0);
    put(256 + 32, 24);
    put(0x280, 22); // DT_TEXTREL
    put(0x2a0, 0x400200); // the loader's eight-byte field starts before the repair
    put(0x2a8, 8); // R_X86_64_RELATIVE
    map[60..62].copy_from_slice(&4u16.to_le_bytes());
    let mut plan = PatchPlan {
        lld: false,
        originals: Vec::new(),
        repairs: vec![FieldWrite {
            target: bald_input_cache_patch::FieldTarget::Section,
            output_offset: 0x204,
            value: 0x14000000,
            width: 4,
        }],
        code_rewrites: Vec::new(),
        files: Vec::new(),
        build_id: None,
    };
    assert!(validate_patch_plan(&map, &plan).is_err());
    plan.repairs[0].output_offset = 0x210;
    assert!(validate_patch_plan(&map, &plan).is_ok());
}

#[test]
fn filename_repairs_are_confined_to_symbol_string_tables_in_both_byte_orders() {
    for big in [false, true] {
        let mut map = image(big);
        map.resize(0x300, 0);
        let mut put = |at, width, value| {
            bald_test_support_base::bytes::write_word(&mut map, at, width, value, big)
        };
        put(60, 2, 4);
        put(192 + 4, 4, 2); // SHT_SYMTAB
        put(192 + 24, 8, 0x240);
        put(192 + 32, 8, 24);
        put(192 + 40, 4, 3);
        put(256 + 4, 4, 3); // SHT_STRTAB
        put(256 + 24, 8, 0x280);
        put(256 + 32, 8, 16);
        let mut plan = empty_plan();
        plan.repairs.push(FieldWrite {
            target: bald_input_cache_patch::FieldTarget::SymbolName,
            output_offset: 0x281,
            value: b'x'.into(),
            width: 1,
        });
        let (operations, _) = validate_patch_plan(&map, &plan).unwrap().into_parts();
        assert!(
            matches!(&operations[..], [ValidatedPatchOperation::FieldWrite(write)]
            if write.output().as_range() == (0x281..0x282) && write.bytes() == b"x")
        );
        for (offset, width) in [(0x200, 1), (0x270, 1), (0x290, 1), (0x281, 4)] {
            plan.repairs[0].output_offset = offset;
            plan.repairs[0].width = width;
            assert!(validate_patch_plan(&map, &plan).is_err());
        }
        plan.repairs[0].output_offset = 0x281;
        plan.repairs[0].width = 1;
        bald_test_support_base::bytes::write_word(&mut map, 256 + 8, 8, 2, big);
        assert!(validate_patch_plan(&map, &plan).is_err()); // allocated string table
        bald_test_support_base::bytes::write_word(&mut map, 256 + 8, 8, 0, big);
        bald_test_support_base::bytes::write_word(&mut map, 192 + 4, 4, 11, big);
        assert!(validate_patch_plan(&map, &plan).is_err()); // dynamic-only strings
    }
}

#[test]
fn fixed_windows_preserve_instruction_bytes_and_original_repairs_in_both_byte_orders() {
    for big in [false, true] {
        let mut map = image(big);
        let raw = [0x00, 0x00, 0x00, 0x94, 0x5f, 0x24, 0x03, 0xd5];
        map[0x200..0x208].copy_from_slice(&raw);
        for width in [1, 2, 4, 8] {
            assert_eq!(
                transplant_to(&map, &[], PatchReloc::Fixed(width), 0),
                raw[..usize::from(width)]
            );
        }
        map[0x200..0x204].copy_from_slice(&[5, 0, 0, 0x14]);
        let original = FieldWrite {
            target: bald_input_cache_patch::FieldTarget::Section,
            output_offset: 0x200,
            value: u64::from(u32::from_le_bytes(raw[..4].try_into().unwrap())),
            width: 4,
        };
        assert_eq!(
            transplant_to(&map, &[original], PatchReloc::Fixed(8), 0),
            raw
        );
    }
}
#[test]
#[should_panic(expected = "fixed relocation window moved")]
fn fixed_instruction_windows_cannot_be_rebased_as_scalar_fields() {
    transplant_to(&image(false), &[], PatchReloc::Fixed(4), 4);
}

#[test]
fn branch_transplants_independently_reject_wrong_machine_relaxation_and_movement() {
    for big in [false, true] {
        for call in [false, true] {
            let mut map = image(big);
            let machine = if big {
                183u16.to_be_bytes()
            } else {
                183u16.to_le_bytes()
            };
            map[18..20].copy_from_slice(&machine);
            let opcode = if call { 0x94000000u32 } else { 0x14000000 };
            let old = opcode | 17;
            map[0x200..0x204].copy_from_slice(&old.to_le_bytes());
            let mut input = vec![0; 16];
            input[..4].copy_from_slice(&opcode.to_le_bytes());
            assert_eq!(
                transplant_from(&map, &[], PatchReloc::Branch26(call), 0, input.clone()).unwrap(),
                old.to_le_bytes()
            );
            let mut relaxed = map.clone();
            relaxed[0x200..0x204].copy_from_slice(&0xd503201fu32.to_le_bytes());
            assert!(
                transplant_from(&relaxed, &[], PatchReloc::Branch26(call), 0, input.clone())
                    .is_err()
            );
            let mut wrong = input.clone();
            wrong[..4].copy_from_slice(&(opcode ^ 0x80000000).to_le_bytes());
            assert!(transplant_from(&map, &[], PatchReloc::Branch26(call), 0, wrong).is_err());
            let mut moved = vec![0; 16];
            moved[8..12].copy_from_slice(&opcode.to_le_bytes());
            assert!(transplant_from(&map, &[], PatchReloc::Branch26(call), 8, moved).is_err());
            map[18..20].fill(0);
            assert!(transplant_from(&map, &[], PatchReloc::Branch26(call), 0, input).is_err());
        }
    }
}

#[test]
fn scalar_projection_matrix_preserves_endian_signed_limits_and_unaligned_fields() {
    for big in [false, true] {
        for width in [2u8, 4, 8] {
            let bits = u32::from(width) * 8;
            let min = -(1i128 << (bits - 1));
            let max = (1i128 << (bits - 1)) - 1;
            for old in [min, min + 8, -1, 0, 1, max - 8, max] {
                for new_offset in [0u32, 1, 3, 8] {
                    let mut map = image(big);
                    let raw = if big {
                        (old as i64).to_be_bytes()
                    } else {
                        (old as i64).to_le_bytes()
                    };
                    let raw = if big {
                        &raw[8 - width as usize..]
                    } else {
                        &raw[..width as usize]
                    };
                    map[0x200..0x200 + width as usize].copy_from_slice(raw);
                    let before = map.clone();
                    let result =
                        transplant_from(&map, &[], PatchReloc::Pc(width), new_offset, vec![0; 16]);
                    let projected = old - i128::from(new_offset);
                    if width != 8 && !(min..=max).contains(&projected) {
                        assert!(result.is_err());
                    } else {
                        let bytes = result.unwrap();
                        let mut expanded =
                            [if bytes[if big { 0 } else { bytes.len() - 1 }] & 128 != 0 {
                                255
                            } else {
                                0
                            }; 8];
                        if big {
                            expanded[8 - bytes.len()..].copy_from_slice(&bytes);
                        } else {
                            expanded[..bytes.len()].copy_from_slice(&bytes);
                        }
                        let actual = if big {
                            i64::from_be_bytes(expanded)
                        } else {
                            i64::from_le_bytes(expanded)
                        };
                        assert_eq!(actual, (old as i64).wrapping_sub(i64::from(new_offset)));
                    }
                    assert_eq!(map, before, "validation must not mutate the original image");
                    assert_eq!(
                        transplant_to(&map, &[], PatchReloc::Abs(width), new_offset),
                        raw
                    );
                }
            }
        }
    }
}
