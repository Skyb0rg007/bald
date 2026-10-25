#[test]
fn section_layout_preserves_bytes_and_llvm_delimiters() {
    let directory =
        std::env::temp_dir().join(format!("bald-section-layout-{}", std::process::id()));
    std::fs::create_dir_all(&directory).unwrap();
    let path = directory.join("layout");
    let mut input = b" \t\x0b\x0c\r.bar \t\x0b\x0c\r\n\n".to_vec();
    let mut expected = vec![b".bar".to_vec()];
    for padding in ["\u{a0}", "\u{2003}", "\u{3000}", "\u{85}"] {
        for name in [format!("{padding}.bar"), format!(".bar{padding}")] {
            input.extend_from_slice(name.as_bytes());
            input.push(b'\n');
            expected.push(name.into_bytes());
        }
    }
    input.extend_from_slice(b".bar\xff\n.foo suffix words\n.foo\tmore\n.foo\n.bar\xff\n");
    expected.extend([
        b".bar\xff".to_vec(),
        b".foo".to_vec(),
        b".foo\tmore".to_vec(),
    ]);
    std::fs::write(&path, input).unwrap();
    let mut warnings = Vec::new();
    assert_eq!(
        bald_pe_option_files::section_layout(&path, &mut warnings).unwrap(),
        expected
    );
    assert_eq!(warnings.len(), 2);
    assert!(warnings[0].contains("duplicate section '.foo'"));
    assert!(warnings[1].contains("duplicate section '.bar"));
    // Rereading the same file after an edit must select the new identities.
    std::fs::write(&path, b".foo\n.bar\n").unwrap();
    warnings.clear();
    assert_eq!(
        bald_pe_option_files::section_layout(&path, &mut warnings).unwrap(),
        [b".foo".to_vec(), b".bar".to_vec()]
    );
    assert!(warnings.is_empty());
    std::fs::remove_dir_all(directory).unwrap();
}
