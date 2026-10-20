use bald_pe_incr_provider_facts::{Fact, encode, lookup};
use std::collections::BTreeMap;

#[test]
fn a_large_unchanged_provider_requires_only_its_current_root_and_requested_pages() {
    let rows: Vec<_> = (0..16384)
        .map(|name| Fact {
            name,
            kind: 3,
            value: 64,
        })
        .collect();
    let records: BTreeMap<_, _> = encode([7; 16], 9, 11, rows).unwrap().into_iter().collect();
    for name in [0, 1, 8191, 8192, 16383, 16384] {
        let mut reads = 0;
        let actual = lookup([7; 16], 9, 11, name, 3, |key| {
            reads += 1;
            records.get(&key).cloned()
        });
        assert_eq!(actual, (name < 16384).then_some(64));
        assert!(reads <= 9, "unbounded lookup: {reads}");
    }
    assert!(lookup([7; 16], 9, 12, 1, 3, |key| records.get(&key).cloned()).is_none());
    assert!(lookup([7; 16], 8, 11, 1, 3, |key| records.get(&key).cloned()).is_none());
    assert!(lookup([8; 16], 9, 11, 1, 3, |key| records.get(&key).cloned()).is_none());
}

#[test]
fn unrelated_edits_and_old_content_nodes_cannot_supply_a_stale_named_fact() {
    let before: Vec<_> = (0..1024)
        .map(|name| Fact {
            name,
            kind: 3,
            value: 64,
        })
        .collect();
    let mut after = before.clone();
    after[17].value = 128;
    let mut records: BTreeMap<_, _> = encode([1; 16], 0, 3, before).unwrap().into_iter().collect();
    records.extend(encode([1; 16], 0, 4, after).unwrap());
    assert_eq!(
        lookup([1; 16], 0, 4, 17, 3, |key| records.get(&key).cloned()),
        Some(128)
    );
    assert_eq!(
        lookup([1; 16], 0, 4, 18, 3, |key| records.get(&key).cloned()),
        Some(64)
    );
    assert_eq!(
        lookup([1; 16], 0, 3, 17, 3, |key| records.get(&key).cloned()),
        None
    );
    let mut visited = Vec::new();
    assert!(
        lookup([1; 16], 0, 4, 17, 3, |key| {
            visited.push(key);
            records.get(&key).cloned()
        })
        .is_some()
    );
    let leaf = visited.pop().unwrap();
    let original = records[&leaf].clone();
    records.get_mut(&leaf).unwrap()[16] ^= 1;
    assert_eq!(
        lookup([1; 16], 0, 4, 17, 3, |key| records.get(&key).cloned()),
        None
    );
    records.insert(leaf, original);
    records.remove(&leaf);
    assert_eq!(
        lookup([1; 16], 0, 4, 17, 3, |key| records.get(&key).cloned()),
        None
    );
    // A lost required page does not make an unrelated name's proof broad.
    assert_eq!(
        lookup([1; 16], 0, 4, 900, 3, |key| records.get(&key).cloned()),
        Some(64)
    );
}

#[test]
fn ambiguous_or_invalid_input_facts_are_rejected() {
    let row = Fact {
        name: 7,
        kind: 3,
        value: 64,
    };
    for rows in [
        vec![row, row],
        vec![Fact { kind: 2, ..row }],
        vec![Fact {
            kind: 4,
            value: 3,
            ..row
        }],
        vec![Fact {
            kind: 3,
            value: 0,
            ..row
        }],
    ] {
        assert!(encode([1; 16], 0, 1, rows).is_none());
    }
    let records: BTreeMap<_, _> = encode(
        [1; 16],
        0,
        1,
        vec![
            Fact {
                name: 7,
                kind: 1,
                value: 0,
            },
            row,
            Fact {
                name: 7,
                kind: 4,
                value: 1024,
            },
        ],
    )
    .unwrap()
    .into_iter()
    .collect();
    for (kind, value) in [(1, 0), (3, 64), (4, 1024)] {
        assert_eq!(
            lookup([1; 16], 0, 1, 7, kind, |key| records.get(&key).cloned()),
            Some(value)
        );
    }
}

#[test]
fn repeated_owner_edits_keep_stable_pages_and_incomplete_publication_fails_closed() {
    let mut rows: Vec<_> = (0..1024)
        .map(|name| Fact {
            name,
            kind: 3,
            value: 64,
        })
        .collect();
    let mut records: BTreeMap<_, _> = encode([1; 16], 0, 1, rows.clone())
        .unwrap()
        .into_iter()
        .collect();
    let count = records.len();
    for guard in 2..66 {
        rows[17].value = guard;
        records.extend(encode([1; 16], 0, guard, rows.clone()).unwrap());
        assert_eq!(
            records.len(),
            count,
            "obsolete page history grew after an edit"
        );
        assert_eq!(
            lookup([1; 16], 0, guard, 17, 3, |key| records.get(&key).cloned()),
            Some(guard)
        );
    }
    let old = records.clone();
    rows[17].value = 128;
    let next = encode([1; 16], 0, 66, rows).unwrap();
    let complete: BTreeMap<_, _> = next.iter().cloned().collect();
    let mut visited = Vec::new();
    assert_eq!(
        lookup([1; 16], 0, 66, 17, 3, |key| {
            visited.push(key);
            complete.get(&key).cloned()
        }),
        Some(128)
    );
    let leaf = visited.pop().unwrap();
    let mut partial = old;
    partial.extend(next.into_iter().filter(|(key, _)| *key != leaf));
    assert_eq!(
        lookup([1; 16], 0, 66, 17, 3, |key| partial.get(&key).cloned()),
        None
    );
    assert_eq!(
        lookup([1; 16], 0, 66, 900, 3, |key| partial.get(&key).cloned()),
        Some(64)
    );
}
