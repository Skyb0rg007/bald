mod bench;

use super::{decode, lookup};
use bald_macho_dyld::Export;
use std::collections::BTreeMap;

fn export(name: &[u8], addr: u64, weak: bool) -> Export<'_> {
    Export { name, addr, weak, thread_local: false, absolute: false, reexport: None }
}

#[test]
fn looks_up_and_decodes_what_the_encoder_writes() {
    assert_eq!(super::flags(&[], b"_missing"), Ok(None));
    assert!(super::flags(&[0], b"_missing").is_err());
    let trie = bald_macho_dyld::encode_exports(vec![
        export(b"_main", 0x4000, false),
        export(b"_mainly", 0x4010, true),
        export(b"_other", 0x4020, false),
    ]);
    assert_eq!(lookup(&trie, b"_main"), Some(Some((0, 0x4000))));
    assert_eq!(lookup(&trie, b"_mainly"), Some(Some((4, 0x4010))));
    assert_eq!(lookup(&trie, b"_mai"), Some(None));
    assert_eq!(lookup(&trie, b"_absent"), Some(None));
    let mut all = decode(&trie).unwrap();
    all.sort();
    assert_eq!(
        all,
        [(b"_main".to_vec(), (0, 0x4000)), (b"_mainly".to_vec(), (4, 0x4010)), (b"_other".to_vec(), (0, 0x4020)),]
    );
    // Cut short, it reads as malformed rather than panicking.
    for cut in 1..trie.len().min(12) {
        let _ = lookup(&trie[..cut], b"_other");
        let _ = decode(&trie[..cut]);
    }
}

#[test]
fn streaming_edges_preserve_valid_lookup_and_decode_order() {
    for count in [0, 1, 2, 17, 128, 4096] {
        for shape in 0..3 {
            let names: Vec<Vec<u8>> = (0..count)
                .map(|i| match shape {
                    0 => format!("_symbol_{i:08x}").into_bytes(),
                    1 => format!("{}_{i}", "prefix".repeat(32)).into_bytes(),
                    _ => {
                        let mut name = vec![1 + (i % 255) as u8];
                        name.extend_from_slice(format!("_{i}").as_bytes());
                        name
                    }
                })
                .collect();
            let trie = bald_macho_dyld::encode_exports(
                names
                    .iter()
                    .enumerate()
                    .map(|(i, name)| Export {
                        name,
                        addr: u64::MAX - i as u64,
                        weak: i % 3 == 0,
                        thread_local: i % 5 == 0,
                        absolute: false,
                        reexport: None,
                    })
                    .collect(),
            );
            let expected: BTreeMap<_, _> = names
                .iter()
                .enumerate()
                .map(|(i, name)| {
                    (name.clone(), (u64::from(i % 5 == 0) | (4 * u64::from(i % 3 == 0)), u64::MAX - i as u64))
                })
                .collect();
            let mut decoded = decode(&trie).unwrap();
            decoded.sort();
            assert_eq!(decoded, expected.clone().into_iter().collect::<Vec<_>>());
            for name in &names {
                assert_eq!(lookup(&trie, name), Some(expected.get(name).copied()));
                let mut missing = name.clone();
                missing.push(0xff);
                assert_eq!(lookup(&trie, &missing), Some(None));
                for end in [0, name.len() / 2, name.len().saturating_sub(1)] {
                    assert_eq!(lookup(&trie, &name[..end]), Some(expected.get(&name[..end]).copied()));
                }
            }
        }
    }
}

#[test]
fn malformed_later_edges_and_empty_labels_read_without_panicking() {
    // A valid first edge must not hide a malformed later edge.
    let broken = [0, 2, b'a', 0, 6, b'b'];
    assert_eq!(lookup(&broken, b"a"), None);
    assert_eq!(decode(&broken), None);
    let fixtures: [&[u8]; 8] = [
        &[],
        &[0],
        &[0, 0],
        &[0, 1, 0, 0],
        &[0, 1, b'a', 0, 0],
        &[0, 2, b'a', 0, 8, b'a', 0, 8, 2, 0, 1, 0],
        &[2, 0, 7, 1, b'a', 0, 0],
        &broken,
    ];
    for bytes in fixtures {
        for name in [b"".as_slice(), b"a", b"aa", b"aaa", b"b"] {
            let _ = lookup(bytes, name);
        }
        let _ = decode(bytes);
    }
    assert_eq!(decode(&[]), Some(Vec::new()));
    assert_eq!(decode(&[0, 0]), Some(Vec::new()));
    assert_eq!(lookup(&[0, 0], b"a"), Some(None));
    let valid = bald_macho_dyld::encode_exports(vec![
        export(b"_a", 1, false),
        export(b"_ab", 2, true),
        export(b"_other", 3, false),
    ]);
    for end in 0..valid.len() {
        let bytes = &valid[..end];
        let _ = decode(bytes);
        for name in [b"".as_slice(), b"_a", b"_ab", b"_other", b"_missing"] {
            let _ = lookup(bytes, name);
        }
    }
    assert_eq!(lookup(&valid, b"_ab"), Some(Some((4, 2))));
}

#[test]
fn mutated_and_arbitrary_input_never_panics() {
    let valid = bald_macho_dyld::encode_exports(vec![
        export(b"_a", 1, false),
        export(b"_ab", 2, true),
        export(b"_other", 3, false),
    ]);
    for at in 0..valid.len() {
        for byte in 0..=255 {
            let mut bytes = valid.clone();
            bytes[at] = byte;
            let _ = decode(&bytes);
            for name in [b"".as_slice(), b"_a", b"_ab", b"_other", b"_missing"] {
                let _ = lookup(&bytes, name);
            }
        }
    }
    let mut state = 0x123456789abcdef0u64;
    for len in 0..64 {
        for _ in 0..1000 {
            let bytes: Vec<_> = (0..len)
                .map(|_| {
                    state ^= state << 13;
                    state ^= state >> 7;
                    state ^= state << 17;
                    state as u8
                })
                .collect();
            let _ = decode(&bytes);
            for name in [b"".as_slice(), b"a", b"aa", b"_missing"] {
                let _ = lookup(&bytes, name);
            }
        }
    }
}

#[test]
fn edge_labels_keep_exact_nul_bounds_at_search_boundaries() {
    for padding in 0..32 {
        for len in [0, 1, 2, 3, 7, 8, 15, 16, 17, 31, 32, 33, 63, 64, 65, 255, 256, 257, 4096] {
            for child in [0usize, 127, 128, 16384, 0x1fff_ffff] {
                let label: Vec<_> = (0..len).map(|i| 1 + (i % 255) as u8).collect();
                let mut bytes = vec![0xff; padding];
                bytes.push(1);
                bytes.extend_from_slice(&label);
                let nul_at = bytes.len();
                bytes.push(0);
                let mut value = child;
                loop {
                    let byte = (value & 127) as u8;
                    value >>= 7;
                    bytes.push(byte | if value == 0 { 0 } else { 128 });
                    if value == 0 {
                        break;
                    }
                }
                let mut found = Vec::new();
                assert_eq!(
                    super::edges(&bytes, padding, |label, child| {
                        found.push((label.to_vec(), child));
                        Some(())
                    }),
                    Some(())
                );
                assert_eq!(found, [(label, child)]);
                for cut in [nul_at, bytes.len() - 1] {
                    let mut visited = false;
                    assert_eq!(
                        super::edges(&bytes[..cut], padding, |_, _| {
                            visited = true;
                            Some(())
                        }),
                        None
                    );
                    assert!(!visited);
                }
            }
        }
    }
}

#[test]
fn decoded_leaf_and_prefix_names_keep_exact_capacity() {
    let mut names = vec![Vec::new()];
    for length in [0, 1, 2, 7, 8, 9, 31, 32, 63] {
        let mut name = b"component::".repeat(24);
        name.resize(name.len() + length, b'x');
        names.push(name);
    }
    let trie = bald_macho_dyld::encode_exports(
        names.iter().enumerate().map(|(i, name)| export(name, i as u64, i % 2 == 0)).collect(),
    );
    let mut actual = decode(&trie).unwrap();
    actual.sort();
    let mut expected: Vec<_> =
        names.iter().enumerate().map(|(i, name)| (name.clone(), (if i % 2 == 0 { 4 } else { 0 }, i as u64))).collect();
    expected.sort();
    assert_eq!(actual, expected);
    for (name, _) in actual {
        assert_eq!(name.capacity(), name.len());
    }
}

#[test]
fn strong_overrides_are_distinct_from_weak_exports() {
    let strong = bald_macho_dyld::encode_exports(vec![export(b"_hook", 16, false)]);
    let weak = bald_macho_dyld::encode_exports(vec![export(b"_hook", 16, true)]);
    let names = [b"_hook".to_vec()].into_iter().collect();
    assert!(super::has_strong_override(&strong, &names).unwrap());
    assert!(!super::has_weak(&strong).unwrap());
    assert!(!super::has_strong_override(&weak, &names).unwrap());
    assert!(super::has_weak(&weak).unwrap());
    assert!(!super::has_strong_override(&strong, &Default::default()).unwrap());
}
