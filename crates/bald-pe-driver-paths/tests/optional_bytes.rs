use bald_pe_driver_paths::inputs::optional_includes;
use bald_test_support_codecs::fixtures::archive_member;

#[test]
fn optional_and_glob_roots_preserve_distinct_native_symbol_bytes() {
    let raw = b"root\xff".as_slice();
    let replacement = "root\u{fffd}".as_bytes();
    let table_size = 4 + 8 + raw.len() + 1 + replacement.len() + 1;
    let member_offset = (8 + 60 + table_size).next_multiple_of(2) as u32;
    let mut table = 2u32.to_be_bytes().to_vec();
    table.extend_from_slice(&member_offset.to_be_bytes());
    table.extend_from_slice(&member_offset.to_be_bytes());
    table.extend_from_slice(raw);
    table.push(0);
    table.extend_from_slice(replacement);
    table.push(0);
    let mut archive = b"!<arch>\n".to_vec();
    archive_member(&mut archive, "/", &table);
    archive_member(&mut archive, "member.obj/", b"object");
    let inputs = [archive.as_slice()];
    assert_eq!(
        optional_includes(&[raw, b"absent"], &[], &inputs).unwrap(),
        [raw.to_vec()]
    );
    assert_eq!(
        optional_includes(&[replacement], &[], &inputs).unwrap(),
        [replacement.to_vec()]
    );
    assert_eq!(
        optional_includes(&[], &["root*".into()], &inputs).unwrap(),
        [raw.to_vec(), replacement.to_vec()]
    );
}
