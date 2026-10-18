use super::{ValidatedPatchOperation, code_writes, compile_transplant, validate_patch_plan};
use bald_input_cache_patch::{BuildIdDescriptor, FieldWrite, PatchPlan, PatchReloc};

fn image(big: bool) -> Vec<u8> {
    let mut bytes = vec![0; 0x220];
    bytes[..7].copy_from_slice(&[0x7f, b'E', b'L', b'F', 2, if big { 2 } else { 1 }, 1]);
    let mut put = |at: usize, width: usize, value: u64| {
        let value = if big {
            value.to_be_bytes()
        } else {
            value.to_le_bytes()
        };
        bytes[at..at + width].copy_from_slice(if big {
            &value[8 - width..]
        } else {
            &value[..width]
        });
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
            output_offset: 0x200,
            value: u64::from(u32::from_le_bytes(raw[..4].try_into().unwrap())),
            width: 4,
        };
        let originals = code_writes(&map, &[original]).unwrap();
        let copied =
            compile_transplant(&map, &originals, 0x200, 0, 8, PatchReloc::Abs(8), 8).unwrap();
        assert_eq!(copied.bytes(), raw);
        let moved =
            compile_transplant(&map, &originals, 0x200, 0, 8, PatchReloc::Pc(8), 8).unwrap();
        let value = if big {
            i64::from_be_bytes(raw)
        } else {
            i64::from_le_bytes(raw)
        }
        .wrapping_sub(8);
        assert_eq!(
            moved.bytes(),
            if big {
                value.to_be_bytes()
            } else {
                value.to_le_bytes()
            }
        );
        assert_ne!(
            compile_transplant(&map, &[], 0x200, 0, 8, PatchReloc::Abs(8), 8)
                .unwrap()
                .bytes(),
            raw
        );
    }
}

#[test]
fn original_and_final_writes_are_ordered_and_build_id_never_overlaps() {
    let map = image(false);
    let mut plan = PatchPlan {
        originals: vec![FieldWrite {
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
            output_offset: 0x100,
            value: 0,
            width: 4,
        }],
        vec![FieldWrite {
            output_offset: 0x21e,
            value: 0,
            width: 4,
        }],
        vec![FieldWrite {
            output_offset: 0x200,
            value: 0,
            width: 9,
        }],
        vec![FieldWrite {
            output_offset: 0x200,
            value: 0,
            width: 0,
        }],
        vec![
            FieldWrite {
                output_offset: 0x200,
                value: 0,
                width: 4,
            },
            FieldWrite {
                output_offset: 0x203,
                value: 0,
                width: 4,
            },
        ],
    ] {
        assert!(code_writes(&map, &writes).is_err());
    }
}
