use bald_wasm_dso::dso::Library;
use std::path::Path;

fn section(id: u8, payload: &[u8]) -> Vec<u8> {
    assert!(payload.len() < 128);
    [vec![id, payload.len() as u8], payload.to_vec()].concat()
}
fn module(sections: &[(u8, &[u8])]) -> Vec<u8> {
    let mut bytes = b"\0asm\x01\0\0\0".to_vec();
    bytes.extend(section(0, b"\x08dylink.0\x01\x04\0\0\0\0"));
    for &(id, payload) in sections {
        bytes.extend(section(id, payload));
    }
    bytes
}
fn parse(bytes: &[u8]) -> anyhow::Result<Option<Library>> {
    Library::parse(Path::new("fixture.so"), bytes)
}

#[test]
fn library_bodies_are_not_linker_inputs() {
    for body in [
        &[0, 0x41, 42, 0x0b][..],   // valid control
        &[0, 0x1a, 0x41, 42, 0x0b], // stack underflow
        &[0, 0x20, 99, 0x0b],       // bad local index
        &[0, 0xff, 0x0b],           // unknown opcode
    ] {
        let code = [vec![1, body.len() as u8], body.to_vec()].concat();
        let bytes = module(&[
            (1, &[1, 0x60, 0, 1, 0x7f]),
            (3, &[1, 0]),
            (7, &[1, 1, b'f', 0, 0]),
            (10, &code),
        ]);
        assert!(parse(&bytes).unwrap().unwrap().exports.contains_key("f"));
        assert_eq!(
            wasmparser::Validator::new().validate_all(&bytes).is_ok(),
            body[1] == 0x41
        );
    }
}

#[test]
fn every_export_namespace_is_bounds_checked() {
    for kind in [0, 1, 2, 3, 4] {
        let bytes = module(&[(7, &[1, 1, b'x', kind, 0])]);
        let error = parse(&bytes).err().unwrap().to_string();
        assert!(error.contains("export index"), "{kind}: {error}");
    }
}

#[test]
fn interface_contract_does_not_depend_on_body_verification() {
    let cases = [
        // Out-of-range function type, even when unexported.
        module(&[(1, &[1, 0x60, 0, 0]), (3, &[1, 1]), (10, &[1, 2, 0, 0x0b])]),
        // Tag signatures cannot return values.
        module(&[(1, &[1, 0x60, 0, 1, 0x7f]), (13, &[1, 0, 0])]),
        // Global reference type points beyond the type section.
        module(&[(6, &[1, 0x63, 0, 0, 0xd0, 0, 0x0b])]),
        // Duplicate exports, including memory exports we do not retain.
        module(&[(5, &[1, 0, 1]), (7, &[2, 1, b'm', 2, 0, 1, b'm', 2, 0])]),
        // Duplicate and out-of-order sections.
        module(&[(1, &[0]), (1, &[0])]),
        module(&[(3, &[0]), (1, &[0])]),
        // Missing code for a declared function.
        module(&[(1, &[1, 0x60, 0, 0]), (3, &[1, 0])]),
        // Non-function type referenced by a function declaration.
        module(&[(1, &[1, 0x5f, 0]), (3, &[1, 0]), (10, &[1, 2, 0, 0x0b])]),
    ];
    for (index, bytes) in cases.iter().enumerate() {
        assert!(parse(bytes).is_err(), "case {index}");
    }
}
