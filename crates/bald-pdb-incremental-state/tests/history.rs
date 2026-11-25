use bald_codeview_types::{FIRST, Index, Map, Space};
use bald_pdb_incremental_state::state::{History, State, retire_ownership, serialize_state, state};
use std::borrow::Cow;

fn bytes(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i.wrapping_mul(131) ^ (i >> 5)) as u8).collect()
}

fn check(raw: &[u8], s: &State<'_>) {
    let encoded = serialize_state(raw, s);
    let mut decoded = state(&encoded).unwrap();
    assert_eq!(decoded.types, raw);
    assert_eq!(decoded.names, s.names);
    assert_eq!(decoded.owned, s.owned);
    assert_eq!(decoded.before, s.before);
    assert_eq!(decoded.after, s.after);
    assert_eq!(decoded.total, s.total);
    assert_eq!(decoded.can_change_types, s.can_change_types);
    assert!(!decoded.fresh);
    assert!(decoded.map.id_start.is_none());
    for (a, b) in decoded.map.records.iter().zip(s.map.records.iter()) {
        assert_eq!((a.space, a.value), (b.space, b.value));
    }
    assert_eq!(decoded.map.records.len(), s.map.records.len());
    assert_eq!(
        decoded.history.as_ref().map(|h| (&h.base, &h.mapping)),
        s.history.as_ref().map(|h| (&h.base, &h.mapping))
    );
    decoded.owned.fill(false);
    assert_eq!(retire_ownership(&encoded).unwrap(), serialize_state(raw, &decoded));
}

#[test]
fn small_and_large_histories_round_trip_and_retire() {
    for count in [0, 1, 7, 8, 9, 31, 32, 33, 257, 767, 768, 769, 1023, 1024, 1025, 4095, 4096, 4097, 65536] {
        for shape in 0..6 {
            let entries = if matches!(shape, 0 | 5) { count } else { count.min(17) };
            let raw = bytes(if shape == 5 { count } else { count % 37 });
            let names = bytes(if shape == 5 { count } else { count % 11 });
            let mapping = std::array::from_fn(|space| {
                let len = match shape {
                    2 if space == 0 => count,
                    3 if space == 1 => count,
                    4 => count / (1 + space * 2),
                    _ => 0,
                };
                (0..len).map(|i| [0, FIRST, 0x8000_0000, u32::MAX][i % 4]).collect()
            });
            let mut map = Map::embedded(
                (0..entries)
                    .map(|i| Index { space: if i % 3 == 0 { Space::Id } else { Space::Type }, value: FIRST + i as u32 })
                    .collect(),
            );
            map.id_start = (shape % 2 == 0).then_some(entries / 2);
            let s = State {
                types: b"predecessor types differ from raw argument",
                names: Cow::Borrowed(&names),
                fresh: shape % 2 == 0,
                map,
                owned: (0..entries).map(|i| i % 3 == 0).collect(),
                before: [0, 0],
                after: [entries, entries],
                total: [entries + 1, entries + 2],
                can_change_types: shape % 2 == 1,
                history: (shape != 0)
                    .then(|| History { base: bytes(if matches!(shape, 1 | 4) { count } else { 0 }), mapping }),
            };
            check(&raw, &s);
        }
    }
}

#[test]
fn inconsistent_owned_lengths_write_one_record_per_flag() {
    for count in [1, 17, 257] {
        for owned in [0, count - 1, count + 1] {
            let s = State {
                types: &[],
                names: Cow::Borrowed(&[]),
                fresh: false,
                map: Map::embedded((0..count).map(|i| Index { space: Space::Type, value: FIRST + i as u32 }).collect()),
                owned: vec![true; owned],
                before: [0; 2],
                after: [count; 2],
                total: [count; 2],
                can_change_types: true,
                history: Some(History { base: bytes(17), mapping: [vec![0, u32::MAX], vec![]] }),
            };
            let actual = serialize_state(b"raw", &s);
            // The record count comes from the map; one record per ownership flag.
            let records = 8 + 3 + 8 + 6 * 8;
            assert_eq!(actual[records..records + 8], (count as u64).to_le_bytes());
            let written = owned.min(count);
            assert_eq!(actual.len(), records + 8 + written * 24 + 8 + 8 + 49);
            match state(&actual) {
                Some(decoded) => assert!(owned > count && decoded.owned.len() == count),
                None => assert!(owned < count),
            }
        }
    }
}

#[test]
fn state_wire_format_is_length_prefixed_little_endian_words() {
    let s = State {
        types: &[],
        names: Cow::Borrowed(b"n"),
        fresh: false,
        map: Map::embedded(vec![Index { space: Space::Id, value: FIRST }]),
        owned: vec![true],
        before: [1, 2],
        after: [3, 4],
        total: [5, 6],
        can_change_types: true,
        history: Some(History { base: b"b".to_vec(), mapping: [vec![7], vec![]] }),
    };
    let word = |value: u64| value.to_le_bytes();
    let mut expected = Vec::new();
    for part in [&word(1)[..], b"r", &word(1), b"n"] {
        expected.extend_from_slice(part);
    }
    for value in [1, 2, 3, 4, 5, 6, 1, 1, u64::from(FIRST), 1, 1, 29, 1] {
        expected.extend_from_slice(&word(value));
    }
    for part in [&b"b"[..], &word(1), &7u32.to_le_bytes(), &word(0)] {
        expected.extend_from_slice(part);
    }
    assert_eq!(serialize_state(b"r", &s), expected);
}
