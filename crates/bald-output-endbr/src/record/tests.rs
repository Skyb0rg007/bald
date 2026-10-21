use super::Owners;
use bald_elf_incr_cet_state::{Record, Target};

#[test]
fn inline_owner_promotes_only_for_distinct_owners_and_encodes_canonical_ids() {
    let target = Target {
        count: 7,
        hard: true,
        raw: false,
    };
    let mut owners = Owners::None;
    owners.push(3);
    owners.push(3);
    assert!(matches!(owners, Owners::One(3)));
    owners.push(1);
    owners.push(3);
    owners.push(0);
    let bytes = owners.encode(target).unwrap();
    let decoded = Record::decode(&bytes).unwrap();
    assert_eq!(decoded.current, target);
    assert_eq!(decoded.baseline, target);
    assert_eq!(decoded.owners, [0, 1, 3]);
    assert_eq!(bytes.len(), 26);
}

#[test]
fn cursor_matches_directory_for_aliases_reordering_and_absent_targets() {
    use super::{Row, row_index};
    let target = Target {
        count: 0,
        hard: false,
        raw: true,
    };
    for count in [0, 1, 2, 17, 1024] {
        let rows: Vec<_> = (0..count)
            .map(|i| Row {
                offset: i * 8 + 16,
                target,
                owners: Owners::None,
            })
            .collect();
        let forward: Vec<_> = rows.iter().map(|row| row.offset).collect();
        let mut reverse = forward.clone();
        reverse.reverse();
        let mut scattered = Vec::new();
        for offset in &reverse {
            scattered.extend([*offset, *offset, *offset + 1, 0, u64::MAX]);
        }
        for offsets in [forward, reverse, scattered, vec![0, 16, u64::MAX]] {
            let mut next = 0;
            for offset in offsets {
                assert_eq!(
                    row_index(&rows, offset, &mut next),
                    rows.binary_search_by_key(&offset, |row| row.offset).ok()
                );
            }
        }
    }
}
