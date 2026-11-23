use bald_script_parse::parse_linking_bytes_with_context;
fn parse(src: &[u8], lld: bool) -> bald_script_types::Script {
    parse_linking_bytes_with_context(src, None, false, lld, (None, None), 4096, Default::default()).unwrap()
}
#[test]
fn lld_body_tokens_and_assert_messages() {
    for message in ["error:overflow", "x=y", "a==b", "e:"] {
        parse(
            format!("ASSERT(1, {message}) SECTIONS {{ .o : {{ *(.ro=x), *(.b) LONG(1), *(.c) }} }}").as_bytes(),
            true,
        );
    }
    parse(b"SECTIONS { .o : { *(.ro&x .ro@x .ro<x .ro>x .ro|x) } }", true);
}
#[test]
fn gnu_expression_names_are_not_script_keywords() {
    for name in [
        "l", "o", "len", "org", "MEMORY", "VERSION", "INPUT", "GROUP", "OUTPUT", "ENTRY", "SECTIONS", "PHDRS",
        "TARGET", "MAP",
    ] {
        parse(
            format!("SECTIONS {{ .text : {{ *(.text) {name} = .; }} x = {name}; y = DEFINED({name}); }}").as_bytes(),
            false,
        );
    }
}
#[test]
fn file_quotes_and_native_library_names_survive() {
    // Windows cannot name a file with the non-UTF-8 byte; Unix keeps it.
    if cfg!(windows) {
        let script = b"INPUT(\"-lz\" -lz \"-lq\xff\")";
        assert!(
            parse_linking_bytes_with_context(script, None, false, false, (None, None), 4096, Default::default())
                .is_err()
        );
        return;
    }
    let script = parse(b"INPUT(\"-lz\" -lz \"-lq\xff\")", false);
    assert!(script.inputs[0].quoted);
    assert!(!script.inputs[1].quoted);
    assert_eq!(script.inputs[2].path.as_os_str().as_encoded_bytes(), b"-lq\xff");
}
#[test]
fn personality_flag_names() {
    parse(b"SECTIONS { .o : { INPUT_SECTION_FLAGS(!SHF_MASKOS) *(.a) } }", false);
    parse(b"SECTIONS { .o : { INPUT_SECTION_FLAGS(SHF_ARM_PURECODE) *(.a) INPUT_SECTION_FLAGS(SHF_AARCH64_PURECODE) *(.b) } }", true);
}
