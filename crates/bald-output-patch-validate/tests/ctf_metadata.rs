use bald_input_cache_patch::{Metadata, PatchPlan};
use bald_output_patch_validate::{ValidatedPatchOperation, validate_patch_plan};

fn image(big: bool) -> Vec<u8> {
    let mut bytes = vec![0; 0x240];
    bytes[..7].copy_from_slice(&[0x7f, b'E', b'L', b'F', 2, if big { 2 } else { 1 }, 1]);
    let mut put = |at, width, value| bald_test_support_base::bytes::write_word(&mut bytes, at, width, value, big);
    put(18, 2, 62);
    put(20, 4, 1);
    put(40, 8, 64);
    put(52, 2, 64);
    put(58, 2, 64);
    put(60, 2, 3);
    put(62, 2, 2);
    put(128, 4, 1);
    put(132, 4, 1);
    put(152, 8, 0x200);
    put(160, 8, 16);
    put(192, 4, 6);
    put(196, 4, 3);
    put(216, 8, 0x220);
    put(224, 8, 16);
    bytes[0x220..0x230].copy_from_slice(b"\0.ctf\0.shstrtab\0");
    bytes
}
fn plan(offset: u64, len: usize) -> PatchPlan {
    PatchPlan {
        lld: false,
        metadata: Some(Box::new(Metadata { section: 1, offset, bytes: vec![0x7a; len] })),
        originals: Vec::new(),
        repairs: Vec::new(),
        code_rewrites: Vec::new(),
        files: Vec::new(),
        build_id: None,
    }
}
#[test]
fn metadata_replaces_exactly_the_non_loaded_ctf_section_in_both_byte_orders() {
    for big in [false, true] {
        let mut bytes = image(big);
        let patch = plan(0x200, 16);
        let (operations, _) = validate_patch_plan(&bytes, &patch).unwrap().into_parts();
        assert_eq!(operations.len(), 1);
        let ValidatedPatchOperation::Window(copy) = &operations[0] else { panic!("expected one blob copy") };
        assert_eq!(copy.input(), &[0x7a; 16]);
        assert_eq!(copy.output().as_range(), 0x200..0x210);
        assert!(copy.relative_windows().is_empty());
        for (offset, size) in [(0x1ff, 16), (0x201, 15), (0x200, 15), (0x200, 17), (0x220, 16)] {
            assert!(validate_patch_plan(&bytes, &plan(offset, size)).is_err());
        }
        for section in [0, 2, 3, usize::MAX] {
            let mut wrong_index = plan(0x200, 16);
            wrong_index.metadata.as_deref_mut().unwrap().section = section;
            assert!(validate_patch_plan(&bytes, &wrong_index).is_err());
        }
        bald_test_support_base::bytes::write_word(&mut bytes, 136, 8, 2, big);
        assert!(validate_patch_plan(&bytes, &patch).is_err());
        bald_test_support_base::bytes::write_word(&mut bytes, 136, 8, 0, big);
        bald_test_support_base::bytes::write_word(&mut bytes, 20, 4, 0, big);
        if !big {
            assert!(validate_patch_plan(&bytes, &patch).is_err());
        }
        bald_test_support_base::bytes::write_word(&mut bytes, 20, 4, 1, big);
        bytes[0x222] = b'x';
        assert!(validate_patch_plan(&bytes, &patch).is_err());
    }
}
