use bald_macho_dylib::parse_dylib_bytes;

fn words(values: &[u32]) -> Vec<u8> {
    values
        .iter()
        .flat_map(|value| value.to_le_bytes())
        .collect()
}
fn fixture(arm64: bool, info: bool, shared: bool, subtree: bool) -> (Vec<u8>, usize) {
    let name = b"/usr/lib/libTest.dylib\0";
    let id_size = (24 + name.len() + 7) & !7;
    let mut id = words(&[13, id_size as u32, 24, 0, 65536, 65536]);
    id.extend_from_slice(name);
    id.resize(id_size, 0);
    let first = 14;
    let second = if shared {
        first
    } else {
        first + if subtree { 12 } else { 4 }
    };
    let mut trie = vec![
        0, 2, b'_', b'f', b'o', b'o', 0, first, b'_', b'b', b'a', b'r', 0, second,
    ];
    for offset in if shared {
        vec![first]
    } else {
        vec![first, second]
    } {
        if subtree {
            trie.extend_from_slice(&[0, 1, b'T', b'a', b'i', b'l', 0, offset + 8]);
        }
        trie.extend_from_slice(&[2, 0, 0, 0]);
    }
    let command_size = if info { 48 } else { 16 };
    let start = 32 + id_size + command_size;
    let export = if info {
        words(&[
            0x80000022,
            48,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            start as u32,
            trie.len() as u32,
        ])
    } else {
        words(&[0x80000033, 16, start as u32, trie.len() as u32])
    };
    let mut blob = words(&[
        0xfeedfacf,
        if arm64 { 0x100000c } else { 0x1000007 },
        if arm64 { 0 } else { 3 },
        6,
        2,
        (id_size + command_size) as u32,
        0x80,
        0,
    ]);
    blob.extend(id);
    blob.extend(export);
    blob.extend(trie);
    (blob, start)
}

#[test]
fn binary_api_accepts_shared_export_paths_and_rejects_ancestor_cycles() {
    for arm64 in [false, true] {
        let cpu = if arm64 { 0x100000c } else { 0x1000007 };
        for info in [false, true] {
            for subtree in [false, true] {
                for shared in [false, true] {
                    let (data, _) = fixture(arm64, info, shared, subtree);
                    let lib = parse_dylib_bytes("fixture.dylib", &data, cpu, None).unwrap();
                    let suffix = if subtree { "Tail" } else { "" };
                    assert_eq!(
                        lib.exports,
                        [
                            format!("_foo{suffix}").into_bytes(),
                            format!("_bar{suffix}").into_bytes()
                        ]
                    );
                }
                let (mut data, start) = fixture(arm64, info, true, subtree);
                data[start + 13] = 0;
                let error = parse_dylib_bytes("cycle.dylib", &data, cpu, None)
                    .err()
                    .unwrap();
                assert!(error.to_string().contains("cycle"), "{error}");
            }
        }
    }
}
