mod reference;

use bald_pdb_model::injected::{add, virtual_name};
use rustc_hash::FxHashMap;

fn check(sources: &[(String, Vec<u8>)]) {
    let keys: Vec<_> = sources
        .iter()
        .flat_map(|(name, _)| [name.clone(), virtual_name(name)])
        .collect();
    let names: FxHashMap<_, _> = keys
        .iter()
        .enumerate()
        .map(|(i, key)| (key.as_str(), i as u32))
        .collect();
    let mut actual_streams = vec![vec![0x5a]; 7];
    let mut expected_streams = actual_streams.clone();
    let actual = add(sources, &names, &mut actual_streams).map_err(|e| e.to_string());
    let expected =
        reference::add(sources, &names, &mut expected_streams).map_err(|e| e.to_string());
    assert_eq!(actual, expected);
    assert_eq!(actual_streams, expected_streams);
}

#[test]
fn accelerated_crc_keeps_all_descriptor_and_stream_bytes() {
    check(&[]);
    for len in [
        0, 1, 2, 7, 8, 15, 16, 17, 31, 32, 33, 63, 64, 65, 127, 128, 129, 255, 256, 257, 1023,
        1024, 4095, 4096, 4097, 16384,
    ] {
        let bytes = (0..len).map(|i| ((i * 73 + i / 256) % 256) as u8).collect();
        check(&[("Folder/VIEW.Natvis".into(), bytes)]);
    }
    for value in 0..=255u8 {
        check(&[("constant.natvis".into(), vec![value; 257])]);
    }
    check(&[("known.natvis".into(), b"123456789".to_vec())]);
    check(
        &(0..64)
            .map(|i| (format!("Directory/VIEW_{i}.Natvis"), vec![i as u8; i * 127]))
            .collect::<Vec<_>>(),
    );
    check(&[
        ("same.natvis".into(), vec![1; 256]),
        ("SAME.NATVIS".into(), vec![2; 256]),
    ]);
}

#[test]
fn descriptor_uses_the_zero_initial_zero_xor_crc_check_value() {
    let sources = vec![("known.natvis".to_owned(), b"123456789".to_vec())];
    let names = FxHashMap::from_iter([("known.natvis", 0)]);
    let mut streams = vec![Vec::new(); 7];
    add(&sources, &names, &mut streams).unwrap();
    // One source: 64-byte descriptor header, 20-byte hash header, 4-byte key,
    // then the descriptor's CRC at byte 8. PDB's zero-initial/zero-xor-out
    // check value is 0x2dfd2d88.
    assert_eq!(&streams[7][96..100], &0x2dfd2d88u32.to_le_bytes());
}

#[test]
fn inline_stream_ids_preserve_info_bytes_and_collision_order() {
    for count in [
        0usize, 1, 2, 3, 7, 8, 9, 16, 31, 32, 33, 64, 1024, 4096, 16384, 32768, 65536,
    ] {
        let named: Vec<_> = (0..count)
            .map(|i| {
                let name = match i % 5 {
                    0 if count <= 1024 => String::new(),
                    1 if count <= 1024 => "/names".to_owned(),
                    2 => format!("/src/files/Directory/VIEW_{i:08x}.Natvis"),
                    3 => format!("/多字节/{i}"),
                    _ => format!("/src/files/scope_{i}/types"),
                };
                (name, if i % 2 == 0 { u32::MAX } else { i as u32 })
            })
            .collect();
        let actual = bald_pdb_model::info_stream([0xff; 16], &named).unwrap();
        let expected = reference::info_stream([0xff; 16], &named).unwrap();
        assert_eq!(actual, expected, "count={count}");
        assert!(actual.capacity() <= expected.capacity(), "count={count}");
    }
}

#[test]
fn large_named_tables_preserve_probe_word_boundaries_and_wraparound() {
    let keys = [
        ("}$wHVE=$", 0usize),
        ("||!)V5kM", 1),
        (":gc~D%#0", 31),
        ("_H8eMTKw", 32),
        ("7E@r@+!p", 63),
        ("}#}>6S?\"", 64),
        ("uDv+}qA?", 2047),
        ("F9_3>E8l", 4095),
        (r"=|SN\8Fs", 8191),
    ];
    for (name, bucket) in keys {
        assert_eq!(
            bald_pdb_model::hash_string_v1(name.as_bytes()) as usize & 8191,
            bucket
        );
    }
    assert_eq!(
        bald_pdb_model::hash_string_v1(keys[8].0.as_bytes()) as u16,
        u16::MAX
    );
    for count in [1023usize, 1024, 1025, 2048, 4096, 16383, 16384, 16385] {
        for key in 0..=keys.len() {
            let named: Vec<_> = (0..count)
                .map(|i| {
                    let at = if key == keys.len() {
                        (i * 7 + i / 33) % keys.len()
                    } else {
                        key
                    };
                    (keys[at].0.to_owned(), u32::MAX - i as u32 * 65537)
                })
                .collect();
            let actual = bald_pdb_model::info_stream([0x42; 16], &named).unwrap();
            let expected = reference::info_stream([0x42; 16], &named).unwrap();
            assert_eq!(actual, expected, "count={count} key={key}");
            assert!(actual.capacity() <= expected.capacity());
        }
    }
}
