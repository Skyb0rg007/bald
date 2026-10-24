use bald_macho_incr_tables::classic::decode_binds;

#[test]
fn repeated_state_and_special_ordinals_preserve_site_target_identity() {
    // ordinal -2, weak symbol a, segment 1 offset 16; bind, skip, bind twice.
    let stream = [
        0x3e, 0x41, b'a', 0, 0x71, 16, 0x90, 0x80, 8, 0xc0, 2, 8, 0x40, b'b', 0, 0x30, 0x60, 0x7f,
        0x90, 0,
    ];
    let binds = decode_binds(&stream).unwrap();
    assert_eq!(binds.len(), 4);
    for (bind, offset) in binds.iter().zip([16, 32, 48, 64]) {
        assert_eq!(bind.seg.index(), 1);
        assert_eq!(bind.seg_off, offset);
    }
    for bind in &binds[..3] {
        assert_eq!(bind.name, b"a");
        assert_eq!(bind.dylib_ordinal.raw(), -2);
        assert!(bind.weak);
    }
    assert_eq!(binds[3].name, b"b");
    assert_eq!(binds[3].dylib_ordinal.raw(), 0);
    assert_eq!(binds[3].addend, -1);
    assert!(!binds[3].weak);
}
