use super::*;

#[test]
fn amd64_import_thunk_checks_its_reach() {
    let mut thunk = [0u8; 6];
    write_import_thunk(&mut thunk, false, 0x1000, 0x2000).unwrap();
    assert_eq!(&thunk[..2], &[0xff, 0x25]);
    assert_eq!(i32::from_le_bytes(thunk[2..].try_into().unwrap()), 0xffa);

    let error = write_import_thunk(&mut thunk, false, 0, u64::MAX).unwrap_err();
    assert!(error.to_string().contains("cannot reach"), "{error}");
}

#[test]
fn arm64_import_thunk_requires_reachable_aligned_slots() {
    let mut thunk = [0u8; 12];
    write_import_thunk(&mut thunk, true, 0x1000, 0x2000).unwrap();
    assert_eq!(
        u32::from_le_bytes(thunk[8..12].try_into().unwrap()),
        0xd61f_0200
    );

    let error = write_import_thunk(&mut thunk, true, 0x1000, 0x2001).unwrap_err();
    assert!(error.to_string().contains("eight-byte aligned"), "{error}");

    let error = write_import_thunk(&mut thunk, true, 0, 1 << 33).unwrap_err();
    assert!(error.to_string().contains("cannot reach"), "{error}");
}
