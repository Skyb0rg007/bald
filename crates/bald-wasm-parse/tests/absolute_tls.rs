use bald_wasm_binary::binary::{name, section, uint};
use bald_wasm_parse::parse::parse;

#[test]
fn absolute_tls_symbol_is_rejected_instead_of_wrapping_export_offsets() {
    let mut symbols = Vec::new();
    uint(&mut symbols, 1);
    symbols.push(1);
    uint(&mut symbols, 0x300);
    name(&mut symbols, "absolute_tls");
    uint(&mut symbols, 0);
    uint(&mut symbols, 0);
    uint(&mut symbols, 4);
    let mut linking = Vec::new();
    name(&mut linking, "linking");
    uint(&mut linking, 2);
    section(&mut linking, 8, &symbols);
    let mut bytes = b"\0asm\x01\0\0\0".to_vec();
    section(&mut bytes, 0, &linking);
    let error = parse("absolute-tls.o".into(), &bytes).err().unwrap();
    assert!(
        format!("{error:#}").contains("TLS data symbol cannot be absolute"),
        "{error:#}"
    );
}
