use bald_pe_write_reloc::imports::write_import_thunk;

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

#[test]
fn arm64_import_thunk_encodes_a_nonzero_slot_offset() {
    let mut thunk = [0xcc; 16];
    write_import_thunk(&mut thunk, true, 0x1000, 0x3008).unwrap();
    let words = [0, 4, 8].map(|at| u32::from_le_bytes(thunk[at..at + 4].try_into().unwrap()));
    // adrp x16, #+2 pages; ldr x16, [x16, #8]; br x16
    assert_eq!(words, [0xd000_0010, 0xf940_0610, 0xd61f_0200]);
    assert_eq!(&thunk[12..], &[0xcc; 4]);
}

#[test]
fn import_thunks_accept_the_signed_reach_boundaries() {
    let rva = 1u64 << 33;
    let mut thunk = [0xcc; 16];
    for delta in [i64::from(i32::MIN), i64::from(i32::MAX)] {
        let slot = (rva as i64 + 6 + delta) as u64;
        write_import_thunk(&mut thunk, false, rva, slot).unwrap();
        assert_eq!(
            i32::from_le_bytes(thunk[2..6].try_into().unwrap()),
            delta as i32
        );
        assert_eq!(&thunk[6..], &[0xcc; 10]);
    }
    for pages in [-(1i64 << 20), (1 << 20) - 1] {
        let slot = (((rva as i64 >> 12) + pages) << 12) as u64 + 4088;
        write_import_thunk(&mut thunk, true, rva, slot).unwrap();
    }
}

#[test]
fn invalid_import_thunks_preserve_the_output() {
    for (arm64, required) in [(false, 6), (true, 12)] {
        for len in 0..required {
            let mut thunk = [0xcc; 16];
            assert!(write_import_thunk(&mut thunk[..len], arm64, 0x1000, 0x2000).is_err());
            assert_eq!(thunk, [0xcc; 16]);
        }
    }
    let rva = 1u64 << 33;
    for (arm64, from, to) in [
        (false, rva, rva + 6 + (1 << 31)),
        (false, rva, rva + 5 - (1 << 31)),
        (false, u64::MAX, 0),
        (true, rva, rva + (1 << 32)),
        (true, rva, rva - (1 << 32) - 4096),
        (true, 0x1000, 0x3004),
    ] {
        let mut thunk = [0xcc; 16];
        assert!(write_import_thunk(&mut thunk, arm64, from, to).is_err());
        assert_eq!(thunk, [0xcc; 16]);
    }
}
