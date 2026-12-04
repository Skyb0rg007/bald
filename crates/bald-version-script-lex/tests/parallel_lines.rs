use bald_version_script_lex::tokenize_bytes_for;

/// A large LLD script tokenizes in line runs; a trailing comment keeps the
/// same text on the one-pass scan, which must give the same tokens.
fn same_as_one_pass(text: &[u8]) {
    let mut serial = text.to_vec();
    serial.extend_from_slice(b"\n# one pass\n");
    assert_eq!(tokenize_bytes_for(text, true), tokenize_bytes_for(&serial, true));
}

fn script(line: impl Fn(usize) -> String) -> Vec<u8> {
    let mut text = String::from("V1 {\n  global:\n");
    let mut index = 0;
    while text.len() < 3 << 20 {
        text.push_str(&line(index));
        index += 1;
    }
    text.push_str("  local: *;\n};\n");
    text.into_bytes()
}

#[test]
fn long_lists_scan_as_in_one_pass() {
    same_as_one_pass(&script(|i| format!("    _ZN4core3fmt{i}Write9write_str17h{i:016x}E;\n")));
    same_as_one_pass(&script(|i| format!("    ns{i}::name*; extern C;a{i}:\n")));
    same_as_one_pass(&script(|i| format!("    na\u{e9}me{i};  =+~ tail{i};\n")));
}

#[test]
fn the_first_error_wins() {
    let mut text = script(|i| format!("    name{i};\n"));
    let middle = text.len() / 2;
    text[middle] = b'(';
    let late = text.len() - 20;
    text[late] = b'<';
    same_as_one_pass(&text);
    assert!(tokenize_bytes_for(&text, true).is_err());
}
