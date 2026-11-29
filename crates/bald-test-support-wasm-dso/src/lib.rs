//! Frozen DSO interface reader, a development-only oracle.
pub mod old;
pub mod oracle;
use bald_wasm_binary::binary::section;
use bald_wasm_dso::dso::Library;
use std::path::Path;

pub fn module(sections: &[(u8, &[u8])]) -> Vec<u8> {
    let mut bytes = b"\0asm\x01\0\0\0".to_vec();
    section(&mut bytes, 0, b"\x08dylink.0\x01\x04\0\0\0\0");
    for &(id, payload) in sections {
        section(&mut bytes, id, payload);
    }
    bytes
}
pub fn compare(bytes: &[u8]) {
    let path = Path::new("fixture.so");
    let old = old::Library::parse(path, bytes);
    if old
        .as_ref()
        .err()
        .and_then(|error| error.downcast_ref::<wasmparser::BinaryReaderError>())
        .is_some_and(bald_test_support_wasm_instructions::unsupported_fp16)
    {
        return;
    }
    let new = Library::parse(path, bytes);
    assert_eq!(
        old.is_ok(),
        new.is_ok(),
        "bytes={bytes:02x?}, old={:?}, new={:?}",
        old.as_ref().err(),
        new.as_ref().err()
    );
    if let (Ok(old), Ok(new)) = (old, new) {
        assert_eq!(old.is_some(), new.is_some());
        if let (Some(old), Some(new)) = (old, new) {
            assert_eq!(old.name, new.name);
            assert_eq!(old.memory64, new.memory64);
            assert_eq!(old.types.section().unwrap(), new.types.section().unwrap());
            assert_eq!(old.exports.len(), new.exports.len());
            for (name, a) in old.exports {
                let b = &new.exports[&name];
                assert_eq!((a.kind as u8, a.type_index, a.ty, a.flags), (b.kind as u8, b.type_index, b.ty, b.flags));
            }
        }
    }
}
