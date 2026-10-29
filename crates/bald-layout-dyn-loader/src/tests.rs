use super::loaded_closure;
use bald_dynamic::{DsoRef, DsoRefKind, SharedObject};
use bald_input_storage::LinkStorage;
use bald_input_types::DsoId;
use std::collections::{BTreeSet, VecDeque};

#[repr(align(8))]
struct Header([u8; 64]);
fn header() -> Header {
    let mut bytes = [0; 64];
    bytes[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    bytes[16..18].copy_from_slice(&3u16.to_le_bytes());
    bytes[18..20].copy_from_slice(&62u16.to_le_bytes());
    Header(bytes)
}
fn dso<'a>(storage: &'a LinkStorage, header: &'a Header, name: &str) -> SharedObject<'a> {
    SharedObject::parse(storage, name.into(), name, &header.0, false).unwrap()
}
fn id(index: usize) -> DsoId {
    DsoId::from_usize_unchecked(index)
}
fn needed(name: &[u8]) -> DsoRef<'_> {
    DsoRef {
        symbol_index: 0,
        variant_cc: false,
        name,
        kind: DsoRefKind::Needed,
        sym_type: 0,
        versioned: false,
    }
}
fn queue_reference(dsos: &[SharedObject], retained: &[DsoId], identities: &[DsoId]) -> Vec<DsoId> {
    let mut seen = BTreeSet::new();
    let mut pending: VecDeque<_> = retained.iter().copied().collect();
    let mut loaded = Vec::new();
    while let Some(index) = pending.pop_front() {
        if !seen.insert(identities[index.index()]) {
            continue;
        }
        loaded.push(index);
        for reference in &dsos[index.index()].refs {
            if reference.kind == DsoRefKind::Needed
                && let Some(provider) = dsos.iter().position(|dso| dso.soname == reference.name)
            {
                pending.push_back(id(provider));
            }
        }
    }
    loaded
}

#[test]
fn retained_aliases_win_before_dependencies_and_first_soname_wins() {
    let storage = LinkStorage::new();
    let header = header();
    let mut dsos: Vec<_> = ["A", "B", "C", "D", "E", "B"]
        .map(|name| dso(&storage, &header, name))
        .into_iter()
        .collect();
    dsos[1].refs = vec![needed(b"C"), needed(b"A"), needed(b"missing")];
    dsos[2].refs = vec![needed(b"D")];
    dsos[3].refs = vec![needed(b"E"), needed(b"B")];
    dsos[4].refs = vec![needed(b"C")];
    let identities = [id(17), id(17), id(91), id(42), id(91), id(88)];
    assert_eq!(
        loaded_closure(&dsos, &[id(1), id(0), id(3), id(1)], &identities),
        [id(1), id(3), id(2)]
    );
    assert_eq!(
        loaded_closure(&dsos, &[id(3)], &identities),
        [id(3), id(4), id(1)]
    );
    assert!(loaded_closure(&dsos, &[], &identities).is_empty());
}

#[test]
fn randomized_closures_match_independent_queue_with_cycles_and_duplicate_identities() {
    let header = header();
    let storage = LinkStorage::new();
    let mut random = 0x1234_5678_9abc_def0u64;
    let mut next = || {
        random = random.wrapping_mul(6364136223846793005).wrapping_add(1);
        random as usize
    };
    for count in (0..=9).chain([17, 32, 64, 129]) {
        for _ in 0..64 {
            let names: Vec<_> = (0..count)
                .map(|i| format!("lib{i}.so").into_bytes())
                .collect();
            let mut dsos: Vec<_> = names
                .iter()
                .map(|name| dso(&storage, &header, std::str::from_utf8(name).unwrap()))
                .collect();
            for dso in &mut dsos {
                dso.soname.clone_from(&names[next() % count]);
                dso.refs = (0..next() % 8)
                    .map(|_| {
                        let kind = match next() % 4 {
                            0 => DsoRefKind::Strong,
                            1 => DsoRefKind::Weak,
                            _ => DsoRefKind::Needed,
                        };
                        let name: &[u8] = if next() % 5 == 0 {
                            b"missing"
                        } else {
                            &names[next() % count]
                        };
                        DsoRef {
                            symbol_index: 0,
                            kind,
                            ..needed(name)
                        }
                    })
                    .collect();
            }
            let retained: Vec<_> = (0..next() % (count * 2 + 1))
                .map(|_| id(next() % count))
                .collect();
            let identities: Vec<_> = (0..count)
                .map(|_| {
                    let value = next();
                    if value % 5 == 0 {
                        DsoId::from_u32(u32::MAX)
                    } else {
                        id(value % count)
                    }
                })
                .collect();
            let expected = queue_reference(&dsos, &retained, &identities);
            let actual = loaded_closure(&dsos, &retained, &identities);
            assert_eq!(actual, expected);
            assert_eq!(actual.capacity(), expected.capacity());
        }
    }
}

#[test]
fn indexed_lookup_preserves_first_binary_soname_and_identity_order() {
    let storage = LinkStorage::new();
    let header = header();
    let mut names: Vec<_> = (0..64).map(|i| format!("name{i}").into_bytes()).collect();
    names[4] = vec![0xff, b'x'];
    names[31] = names[4].clone();
    let mut dsos: Vec<_> = names
        .iter()
        .enumerate()
        .map(|(i, name)| {
            let mut dso = dso(&storage, &header, &format!("input{i}"));
            dso.soname.clone_from(name);
            dso
        })
        .collect();
    // Repeated misses force indexing before the duplicate/binary key is read.
    dsos[0].refs = vec![
        needed(b"absent"),
        needed(b"absent"),
        needed(b"absent"),
        needed(&names[4]),
        needed(&names[7]),
    ];
    dsos[4].refs = vec![needed(&names[20])];
    dsos[7].refs = vec![needed(&names[0])];
    let mut identities: Vec<_> = (0..64).map(id).collect();
    identities[20] = identities[4];
    for roots in [vec![id(0)], vec![id(31), id(0), id(31)]] {
        let expected = queue_reference(&dsos, &roots, &identities);
        assert_eq!(loaded_closure(&dsos, &roots, &identities), expected);
    }
    assert_eq!(
        loaded_closure(&dsos, &[id(0)], &identities),
        [id(0), id(4), id(7)]
    );
}
