use bald_macho_dyld::{Export, encode_exports};
use bald_macho_types::{
    EXPORT_SYMBOL_FLAGS_KIND_ABSOLUTE, EXPORT_SYMBOL_FLAGS_KIND_REGULAR, EXPORT_SYMBOL_FLAGS_KIND_THREAD_LOCAL,
    EXPORT_SYMBOL_FLAGS_REEXPORT, EXPORT_SYMBOL_FLAGS_WEAK_DEFINITION,
};
use std::collections::BTreeMap;

fn read_uleb(bytes: &[u8], cursor: &mut usize) -> u64 {
    let mut value = 0;
    for shift in (0..70).step_by(7) {
        let byte = bytes[*cursor];
        *cursor += 1;
        value |= u64::from(byte & 127) << shift;
        if byte & 128 == 0 {
            return value;
        }
    }
    panic!("unterminated ULEB");
}

type Terminal = (u64, u64, Option<Vec<u8>>);

fn decode(bytes: &[u8], offset: usize, prefix: Vec<u8>, out: &mut BTreeMap<Vec<u8>, Terminal>) {
    let mut cursor = offset;
    let terminal_len = read_uleb(bytes, &mut cursor) as usize;
    let terminal_end = cursor + terminal_len;
    if terminal_len != 0 {
        let flags = read_uleb(bytes, &mut cursor);
        let address = read_uleb(bytes, &mut cursor);
        let reexport = (flags & EXPORT_SYMBOL_FLAGS_REEXPORT != 0).then(|| {
            let end = cursor + bytes[cursor..].iter().position(|&b| b == 0).unwrap();
            let name = bytes[cursor..end].to_vec();
            cursor = end + 1;
            name
        });
        assert_eq!(cursor, terminal_end);
        assert!(out.insert(prefix.clone(), (flags, address, reexport)).is_none());
    }
    let children = bytes[cursor];
    cursor += 1;
    for _ in 0..children {
        let mut name = prefix.clone();
        while bytes[cursor] != 0 {
            name.push(bytes[cursor]);
            cursor += 1;
        }
        cursor += 1;
        let child = read_uleb(bytes, &mut cursor) as usize;
        assert!(child != offset && child < bytes.len());
        decode(bytes, child, name, out);
    }
}

#[test]
fn shared_prefixes_and_uleb_boundaries_round_trip() {
    let addresses = [0, 127, 128, 16383, 16384, u32::MAX as u64, u64::MAX];
    let mut exports = Vec::new();
    let mut expected = BTreeMap::new();
    // Includes names which are themselves prefixes of other names.
    let names: Vec<Vec<u8>> = (0..3000).map(|i| format!("_export{i}").into_bytes()).collect();
    for (i, name) in names.iter().enumerate() {
        let addr = addresses[i % addresses.len()];
        let weak = i % 2 == 0;
        expected.insert(
            name.clone(),
            (if weak { EXPORT_SYMBOL_FLAGS_WEAK_DEFINITION } else { EXPORT_SYMBOL_FLAGS_KIND_REGULAR }, addr, None),
        );
        exports.push(Export { name, addr, weak, thread_local: false, absolute: false, reexport: None });
    }
    exports.reverse();
    let blob = encode_exports(exports);
    assert_eq!(blob.len() % 8, 0);
    assert!(blob.len() > 16384, "exercise multi-byte child offsets");
    let mut decoded = BTreeMap::new();
    decode(&blob, 0, Vec::new(), &mut decoded);
    assert_eq!(decoded, expected);
}

#[test]
fn kinds_weakness_and_reexports_are_encoded_in_terminals() {
    let export = |name, addr, weak, thread_local, absolute, reexport| Export {
        name,
        addr,
        weak,
        thread_local,
        absolute,
        reexport,
    };
    let exports = vec![
        export(b"_tlv", 0x40, false, true, false, None),
        export(b"_abs", u64::MAX, true, false, true, None),
        export(b"_same", 2, false, false, false, Some(b"")),
        export(b"_renamed", 3, false, false, false, Some(b"_original")),
        export(b"", 128, false, false, false, None),
    ];
    let blob = encode_exports(exports);
    assert_eq!(blob.len() % 8, 0);
    let mut decoded = BTreeMap::new();
    decode(&blob, 0, Vec::new(), &mut decoded);
    let expected = BTreeMap::from([
        (b"".to_vec(), (EXPORT_SYMBOL_FLAGS_KIND_REGULAR, 128, None)),
        (b"_tlv".to_vec(), (EXPORT_SYMBOL_FLAGS_KIND_THREAD_LOCAL, 0x40, None)),
        (b"_abs".to_vec(), (EXPORT_SYMBOL_FLAGS_KIND_ABSOLUTE | EXPORT_SYMBOL_FLAGS_WEAK_DEFINITION, u64::MAX, None)),
        (b"_same".to_vec(), (EXPORT_SYMBOL_FLAGS_REEXPORT, 2, Some(Vec::new()))),
        (b"_renamed".to_vec(), (EXPORT_SYMBOL_FLAGS_REEXPORT, 3, Some(b"_original".to_vec()))),
    ]);
    assert_eq!(decoded, expected);
    assert!(encode_exports(Vec::new()).is_empty());
}
