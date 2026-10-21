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
