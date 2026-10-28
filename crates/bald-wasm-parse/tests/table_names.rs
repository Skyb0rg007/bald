use bald_wasm_binary::binary::{name, section, uint};
use bald_wasm_parse::parse;

fn object(import: &str, symbol: bool) -> Vec<u8> {
    let mut bytes = b"\0asm\x01\0\0\0".to_vec();
    let mut imports = vec![1];
    name(&mut imports, "env");
    name(&mut imports, import);
    imports.extend_from_slice(&[1, 0x70, 0, 0]);
    section(&mut bytes, 2, &imports);
    let symbols: &[u8] = if symbol { &[1, 5, 0x10, 0] } else { &[0] };
    let mut linking = Vec::new();
    name(&mut linking, "linking");
    uint(&mut linking, 2);
    section(&mut linking, 8, symbols);
    section(&mut bytes, 0, &linking);
    bytes
}

#[test]
fn only_the_legacy_indirect_table_can_omit_its_symbol() {
    for import in [
        "__indirect_function_table",
        "__indirect_function_tablX",
        "other",
    ] {
        for symbol in [false, true] {
            let bytes = object(import, symbol);
            let parsed = parse::parse("table.o".into(), &bytes);
            let accepted = symbol || import == "__indirect_function_table";
            assert_eq!(parsed.is_ok(), accepted, "import={import}, symbol={symbol}");
            if !accepted {
                let error = format!("{:#}", parsed.err().unwrap());
                assert!(
                    error.contains(&format!(
                        "table import {import} is missing a symbol table entry"
                    )),
                    "{error}"
                );
            }
        }
    }
}
