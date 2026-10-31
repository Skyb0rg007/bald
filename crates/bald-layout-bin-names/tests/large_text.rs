use bald_layout_bin_names::orphan_output_name;
#[test]
fn lld_large_text_prefixes_and_gnu_control() {
    for name in [b".ltext".as_slice(), b".ltext.foo", b".ltext.hot.foo"] {
        assert_eq!(orphan_output_name("a.o", name, false, true), b".ltext");
        assert_eq!(orphan_output_name("a.o", name, false, false), name);
    }
    assert_eq!(
        orphan_output_name("a.o", b".ltext.hot.foo", true, true),
        b".ltext.hot"
    );
    assert_eq!(
        orphan_output_name("a.o", b".ltextfoo", true, true),
        b".ltextfoo"
    );
}
