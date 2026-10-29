use bald_layout_bin_merge_core::merge_hash2;
use bald_layout_bin_names::{output_name, output_name_from};

#[test]
fn output_name_dispatch_preserves_prefix_rules() {
    let cases: &[(&[u8], &[u8])] = &[
        (b".text", b".text"),
        (b".text.hot", b".text"),
        (b".tbss.foo", b".tbss"),
        (b".tdata.foo", b".tdata"),
        (b".data.rel.ro", b".data.rel.ro"),
        (b".data.rel.ro.local", b".data.rel.ro"),
        (b".data.foo", b".data"),
        (b".rodata.str1.1", b".rodata"),
        (b".bss.foo", b".bss"),
        (b".init_array.101", b".init_array"),
        (b".fini_array.101", b".fini_array"),
        // GNU and LLD default scripts only match the unsuffixed preinit list.
        (b".preinit_array", b".preinit_array"),
        (b".preinit_array.01000", b".preinit_array.01000"),
        (b".gcc_except_table.foo", b".gcc_except_table"),
        (b".ldata.foo", b".ldata"),
        (b".lrodata.foo", b".lrodata"),
        (b".lbss.foo", b".lbss"),
        (b".gnu.linkonce.t.foo", b".text"),
        (b".gnu.linkonce.wi.foo", b".debug_info"),
        (b".debug_info", b".debug_info"),
        (b".textual", b".textual"),
        (b"", b""),
    ];
    for &(input, expected) in cases {
        assert_eq!(output_name(input), expected, "{input:?}");
    }
    assert_eq!(
        output_name_from("ordinary.o", b".ctors.101"),
        b".init_array"
    );
    assert_eq!(
        output_name_from("ordinary.o", b".dtors.101"),
        b".fini_array"
    );
    assert_eq!(output_name_from("crtbegin.o", b".ctors"), b".ctors");
    assert_eq!(output_name_from("lib.a(crtendS.o)", b".dtors"), b".dtors");
}
#[test]
fn second_merge_hash_covers_full_range() {
    // Giant links identify duplicates by hash, so every byte must matter.
    for len in 1..=512 {
        let original: Vec<u8> = (0..len).map(|i| (i * 37 + len * 11) as u8).collect();
        let hash = merge_hash2(&original);
        let mut other = original.clone();
        for pos in [0, len / 2, len - 1] {
            other[pos] ^= 1;
            assert_ne!(merge_hash2(&other), hash, "length {len}, byte {pos}");
            other[pos] ^= 1;
        }
        assert_ne!(merge_hash2(&original[..len - 1]), hash, "length {len}");
    }
}
