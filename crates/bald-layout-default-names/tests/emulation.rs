use bald_layout_default_names::emulation_named;
#[test]
fn gnu_emulations_own_their_default_inputs() {
    for name in [
        b".sdata".as_slice(),
        b".sdata.x",
        b".sbss",
        b".sbss.x",
        b".srodata.cst16",
        b".sdata2",
        b".sbss2",
        b".scommon",
        b".dynsbss",
    ] {
        assert!(emulation_named(name, 243));
        assert!(!emulation_named(name, 62));
    }
    assert!(emulation_named(b".note.gnu.arm.ident", 183));
    assert!(!emulation_named(b".note.gnu.arm.ident", 62));
    assert!(emulation_named(b".stub", 62));
}
