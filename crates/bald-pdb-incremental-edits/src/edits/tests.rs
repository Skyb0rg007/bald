use super::{replace_contributions, retire_definitions};
use bald_codeview_types as types;
use bald_pdb_model::Contribution;
use rustc_hash::FxHashSet;

/// An LF_STRUCTURE2 record: 32-bit properties at 4, field list, derivation
/// list and vtable shape at 8, 12 and 16, then its member count, size and
/// name.
fn structure2(count: &[u8]) -> Vec<u8> {
    let mut record = vec![0, 0, 0x09, 0x16];
    record.extend_from_slice(&0x200u32.to_le_bytes());
    for field in [0x1001u32, 0x1002, 0x1003] {
        record.extend_from_slice(&field.to_le_bytes());
    }
    record.extend_from_slice(count);
    record.extend_from_slice(&8u16.to_le_bytes());
    record.extend_from_slice(b"S\0");
    while record.len() % 4 != 0 {
        record.push(0xf0 | (4 - record.len() % 4) as u8);
    }
    let len = (record.len() - 2) as u16;
    record[..2].copy_from_slice(&len.to_le_bytes());
    record
}

/// A superseded definition becomes a forward reference with no members,
/// in place, whatever width its member count's numeric leaf has.
#[test]
fn superseded_definitions_with_wide_member_counts_are_retired() {
    for (count, zero) in [
        (vec![3, 0], vec![0, 0]),
        (vec![0x02, 0x80, 0x00, 0x80], vec![0x02, 0x80, 0, 0]),
        (
            vec![0x04, 0x80, 0x00, 0x00, 0x01, 0x00],
            vec![0x04, 0x80, 0, 0, 0, 0],
        ),
    ] {
        let record = structure2(&count);
        let mut records = types::Records {
            offsets: vec![0],
            bytes: record.clone(),
        };
        let mut hashes = vec![0xff; 4];
        let superseded = FxHashSet::from_iter([types::FIRST]);
        let changed = retire_definitions(&mut records, &mut hashes, &superseded).unwrap();
        assert_eq!(changed, vec![0..record.len()], "{count:?}");
        let retired = &records.bytes;
        assert_eq!(retired.len(), record.len());
        assert_eq!(u32::from_le_bytes(retired[4..8].try_into().unwrap()), 0x280);
        assert!(retired[8..20].iter().all(|&b| b == 0), "{count:?}");
        assert_eq!(&retired[20..20 + zero.len()], zero.as_slice(), "{count:?}");
        assert_eq!(retired[20 + zero.len()..], record[20 + count.len()..]);
        assert_ne!(hashes, [0xff; 4]);
    }
}

/// A re-placed module's contributions replace its old ones, and kept
/// modules' contributions the re-sorted exception table moved follow their
/// records, so the array stays sorted.
#[test]
fn replaced_contributions_move_kept_exception_records() {
    let entry = |module, section, offset| Contribution {
        module,
        section,
        offset,
        size: 12,
        characteristics: 0x4000_0040,
        data_crc: 0,
    };
    let old = [
        entry(0, 1, 0),
        entry(1, 1, 16),
        entry(0, 4, 0),
        entry(1, 4, 12),
        entry(2, 4, 24),
    ];
    let mut dbi = vec![0u8; 64];
    dbi.extend_from_slice(&0xf12e_ba2du32.to_le_bytes()); // DBI SC version 6.0
    for c in &old {
        dbi.extend_from_slice(&bald_pdb_sections::sections::contribution(c));
    }
    let end = dbi.len();
    dbi.extend_from_slice(b"tail");
    // Module 0 gains a record at 12, which pushes modules 1 and 2 down.
    let new = [entry(0, 1, 0), entry(0, 4, 0), entry(0, 4, 12)];
    let moved = [(12, 24), (24, 36)];
    replace_contributions(&mut dbi, 64, end, &[(0, &new)], Some((4, &moved))).unwrap();
    assert_eq!(
        u32::from_le_bytes(dbi[28..32].try_into().unwrap()),
        4 + 6 * 28
    );
    let list: Vec<(u16, u16, u32)> = dbi[68..68 + 6 * 28]
        .chunks(28)
        .map(|e| {
            let at = |i: usize| u32::from_le_bytes(e[i..i + 4].try_into().unwrap());
            (
                u16::from_le_bytes([e[16], e[17]]),
                u16::from_le_bytes([e[0], e[1]]),
                at(4),
            )
        })
        .collect();
    assert_eq!(
        list,
        [
            (0, 1, 0),
            (1, 1, 16),
            (0, 4, 0),
            (0, 4, 12),
            (1, 4, 24),
            (2, 4, 36)
        ]
    );
    assert!(dbi.ends_with(b"tail"));
}
