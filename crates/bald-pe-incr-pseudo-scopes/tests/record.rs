use bald_pe_incr_pseudo_scopes::{View, record};
use std::collections::BTreeMap;
#[test]
fn sorted_unique_users_and_owner_scopes_round_trip() {
    for n in [0, 1, 16, 128] {
        for width in [0, 1, 8, 64] {
            for pool in [1, 7, 1024] {
                let scopes: BTreeMap<_, _> = (0..n)
                    .map(|owner| {
                        (
                            owner * 3,
                            (0..width)
                                .map(|j| (1u128 << 100) + ((owner * 17 + j * 7) % pool) as u128)
                                .collect::<Vec<_>>(),
                        )
                    })
                    .collect();
                let count = n * 3 + 3;
                let actual = record(count, scopes.clone()).unwrap();
                let header = |at: usize| u32::from_le_bytes(actual[at * 4..at * 4 + 4].try_into().unwrap());
                let owners = if width == 0 { 0 } else { n };
                assert_eq!((header(0), header(1)), (count, owners));
                let view = View::parse(&actual).unwrap();
                let mut users: BTreeMap<u128, Vec<u32>> = BTreeMap::new();
                for (&owner, keys) in &scopes {
                    let mut keys = keys.clone();
                    keys.sort_unstable();
                    keys.dedup();
                    assert_eq!(view.owner(owner), Some(keys.clone()));
                    for key in keys {
                        users.entry(key).or_default().push(owner);
                    }
                }
                for (key, users) in users {
                    assert_eq!(view.users(key), Some(users));
                }
                assert_eq!(view.owner(count - 1), Some(Vec::new()));
                assert_eq!(view.owner(count), None);
            }
        }
    }
    assert_eq!(record(1, BTreeMap::from([(1, vec![0])])), None);
}
