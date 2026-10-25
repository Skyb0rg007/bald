use bald_pdb_globals::globals::{GlobalsHash, replace_procedures, replace_publics};
use bald_pdb_index::index::hash_stream;
use bald_pdb_model::PublicSymbol;

#[test]
fn appended_public_fields_terminator_and_padding_match_wire_bytes() {
    let empty_hash = hash_stream(&[]).unwrap();
    let mut psi = vec![0; 28];
    psi[..4].copy_from_slice(&(empty_hash.len() as u32).to_le_bytes());
    psi.extend(empty_hash);
    // Preserve the retired prefix, even when it forces destination growth.
    let mut global = vec![0xa5; 7];
    let symbols = [
        PublicSymbol {
            name: b"a",
            section: 0x1234,
            offset: 0x12345678,
            function: true,
        },
        PublicSymbol {
            name: b"xyz",
            section: 0xabcd,
            offset: u32::MAX,
            function: false,
        },
    ];
    replace_publics(&psi, &mut global, &symbols, None).unwrap();
    assert_eq!(&global[..7], &[0xa5; 7]);
    assert_eq!(
        &global[7..],
        &[
            14, 0, 0x0e, 0x11, 2, 0, 0, 0, 0x78, 0x56, 0x34, 0x12, 0x34, 0x12, b'a', 0, 18, 0,
            0x0e, 0x11, 0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff, 0xcd, 0xab, b'x', b'y', b'z', 0, 0, 0,
        ]
    );
}

#[test]
fn appended_local_and_global_procedure_refs_preserve_module_and_input_offsets() {
    let old = 4u32.to_le_bytes();
    let mut new = old.to_vec();
    for (kind, name) in [(0x110fu16, b"a".as_slice()), (0x1110, b"xyz".as_slice())] {
        let size = (39 + name.len() + 1).next_multiple_of(4);
        let mut record = vec![0; size];
        record[..2].copy_from_slice(&((size - 2) as u16).to_le_bytes());
        record[2..4].copy_from_slice(&kind.to_le_bytes());
        record[39..39 + name.len()].copy_from_slice(name);
        new.extend(record);
        new.extend([2, 0, 6, 0]); // S_END
    }
    let mut hash = GlobalsHash::parse(&hash_stream(&[]).unwrap()).unwrap();
    let mut global = vec![0xa5; 7];
    replace_procedures(
        &old,
        4,
        &new,
        new.len() as u32,
        0x1233,
        &mut global,
        &mut hash,
    )
    .unwrap();
    assert_eq!(&global[..7], &[0xa5; 7]);
    assert_eq!(
        &global[7..],
        &[
            14, 0, 0x27, 0x11, 0, 0, 0, 0, 4, 0, 0, 0, 0x34, 0x12, b'a', 0, 18, 0, 0x25, 0x11, 0,
            0, 0, 0, 52, 0, 0, 0, 0x34, 0x12, b'x', b'y', b'z', 0, 0, 0,
        ]
    );
}

#[test]
fn malformed_saved_public_indices_leave_existing_records_untouched() {
    let empty = hash_stream(&[]).unwrap();
    let mut psi = vec![0; 28];
    psi[..4].copy_from_slice(&(empty.len() as u32).to_le_bytes());
    psi.extend(empty);
    let old = PublicSymbol {
        name: b"original",
        section: 1,
        offset: 8,
        function: true,
    };
    let mut records = Vec::new();
    let saved = replace_publics(&psi, &mut records, &[old], None).unwrap();
    let original_records = records.clone();
    let changed = PublicSymbol {
        name: b"replacement",
        section: 1,
        offset: 16,
        function: false,
    };
    let hash_len = u32::from_le_bytes(saved[..4].try_into().unwrap()) as usize;
    // Corrupt PSI map framing, GSI record framing, bitmap/count agreement,
    // and the 12-byte bucket coordinate. All must reject before appending.
    let mut mutations = vec![
        (4, 1u32),
        (4, u32::MAX),
        (28 + 8, 7),
        (28 + 12, 516),
        (28 + 16, 0),
        (28 + 16 + 8 + 516, 1),
    ];
    mutations.push((28 + hash_len, u32::MAX));
    for (at, value) in mutations {
        let mut bad = saved.clone();
        bad[at..at + 4].copy_from_slice(&value.to_le_bytes());
        let result = replace_publics(
            &bad,
            &mut records,
            std::slice::from_ref(&changed),
            Some(&|_| false),
        );
        assert!(result.is_err(), "accepted mutation {at}={value}");
        assert_eq!(records, original_records, "mutation {at} changed records");
        assert_eq!(
            saved,
            replace_publics(&saved, &mut records, &[], None).unwrap()
        );
    }
}
