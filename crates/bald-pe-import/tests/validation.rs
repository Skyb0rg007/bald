use bald_pe_import::{Needed, plan, plan_mixed, write, write_into};
fn imports() -> Vec<Needed> {
    vec![Needed {
        dll: "kernel32.dll".into(),
        symbol: "ExitProcess".into(),
        name: "ExitProcess".into(),
        hint: 7,
        by_ordinal: false,
    }]
}
#[test]
fn rejects_rva_overflow_without_touching_mixed_output() {
    let plan = plan(&imports(), 8).unwrap();
    let mut bytes = vec![0xa5; usize::try_from(plan.size).unwrap()];
    let before = bytes.clone();
    let error = write_into(&plan, u64::from(u32::MAX), &mut bytes).unwrap_err();
    assert!(error.to_string().contains("exceeds u32"), "{error}");
    assert_eq!(bytes, before);
}

#[test]
fn rejects_short_buffers_and_overflowing_mixed_plans() {
    let plan = plan(&imports(), 8).unwrap();
    let error = write_into(&plan, 0, &mut []).unwrap_err();
    assert!(error.to_string().contains("buffer"), "{error}");

    let error = plan_mixed(&imports(), u64::MAX, 0, 0, 8)
        .err()
        .expect("overflowing mixed plan should fail");
    assert!(error.to_string().contains("overflows u64"), "{error}");
}

#[test]
fn empty_import_set_has_no_table() {
    let plan = plan(&[], 8).unwrap();
    assert_eq!((plan.size, plan.dir_size, plan.iat_size), (0, 0, 0));
    assert!(write(&plan, u64::MAX).unwrap().is_empty());
}

#[test]
fn dll_aliases_merge_without_alphabetizing_descriptors() {
    let mut needed = imports();
    needed[0].dll = "z.dll".into();
    let mut second = needed[0].clone();
    second.dll = "a.dll".into();
    second.symbol = "second".into();
    let mut alias = needed[0].clone();
    alias.dll = "Z.DLL".into();
    alias.symbol = "alias".into();
    needed.extend([second, alias]);
    let plan = plan(&needed, 8).unwrap();
    assert_eq!(plan.dir_size, 60); // two DLLs and the terminating descriptor
    let bytes = write(&plan, 0).unwrap();
    let names: Vec<_> = [12, 32]
        .map(|at| {
            let offset = u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap()) as usize;
            let name = &bytes[offset..];
            &name[..name.iter().position(|&byte| byte == 0).unwrap()]
        })
        .into_iter()
        .collect();
    assert_eq!(names, [b"z.dll".as_slice(), b"a.dll"]);
}

#[test]
fn dll_names_are_byte_aligned_while_hint_names_remain_word_aligned() {
    for width in [4, 8] {
        let mut needed = imports();
        needed[0].dll = "aa.dll".into(); // Seven bytes including the terminator.
        let mut second = needed[0].clone();
        second.dll = "b.dll".into();
        second.symbol = "__imp_second".into();
        needed.push(second);
        let plan = bald_pe_import::plan(&needed, width).unwrap();
        let bytes = bald_pe_import::write(&plan, 0x1000).unwrap();
        let word = |at: usize| u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap()) as usize;
        let first_name = word(12) - 0x1000;
        let second_name = word(32) - 0x1000;
        assert_eq!(second_name, first_name + 7);
        assert_eq!(&bytes[first_name..first_name + 7], b"aa.dll\0");
        assert_eq!(&bytes[second_name..second_name + 6], b"b.dll\0");
        for descriptor in [0, 20] {
            let lookup = word(descriptor) - 0x1000;
            let hint_name = word(lookup) - 0x1000;
            assert_eq!(hint_name % 2, 0);
        }
    }
}
