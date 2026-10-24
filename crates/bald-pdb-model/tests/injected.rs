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
