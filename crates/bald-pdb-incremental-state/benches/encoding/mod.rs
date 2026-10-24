//! Complete state serialization and output destruction, fixture setup untimed.
use bald_codeview_types::{FIRST, Index, Map, Space};
use bald_pdb_incremental_state::state::{History, State, serialize_state, state};
use std::{borrow::Cow, hint::black_box, time::Instant};

pub fn run() {
    let args: Vec<_> = std::env::args().filter(|arg| arg != "--bench").collect();
    let case = args.get(1).map(String::as_str).unwrap_or("maps-65536");
    let iterations: usize = args.get(2).map(|s| s.parse().unwrap()).unwrap_or(50);
    let (shape, count) = case.split_once('-').unwrap();
    let count: usize = count.parse().unwrap();
    let entries = match shape {
        "maps" => count.min(16),
        "both" | "prefix" | "none" => count,
        _ => 0,
    };
    let raw = vec![0x51; if shape == "prefix" { count } else { 32 }];
    let names = vec![0x79; if shape == "both" { count } else { 0 }];
    let base = vec![
        0x37;
        if matches!(shape, "base" | "both") {
            count
        } else {
            0
        }
    ];
    let mappings: [Vec<u32>; 2] = std::array::from_fn(|space| {
        let len = match shape {
            "maps" | "both" => {
                if space == 0 {
                    count
                } else {
                    count / 4
                }
            }
            "prefix" => count.min(16) / (space + 1),
            _ => 0,
        };
        (0..len)
            .map(|i| FIRST + (i as u32).wrapping_mul(17 + space as u32))
            .collect()
    });
    let s = State {
        types: b"unused predecessor raw types",
        names: Cow::Borrowed(&names),
        fresh: false,
        map: Map::embedded(
            (0..entries)
                .map(|i| Index {
                    space: if i % 3 == 0 { Space::Id } else { Space::Type },
                    value: FIRST + i as u32,
                })
                .collect(),
        ),
        owned: (0..entries).map(|i| i % 2 == 0).collect(),
        before: [0, 0],
        after: [entries, entries],
        total: [entries, entries],
        can_change_types: true,
        history: (shape != "none").then_some(History {
            base,
            mapping: mappings,
        }),
    };
    let output = serialize_state(&raw, &s);
    let parsed = state(&output).unwrap();
    assert_eq!(parsed.types, raw);
    assert_eq!(parsed.names, s.names);
    assert_eq!(parsed.owned, s.owned);
    assert_eq!(parsed.map.records.len(), s.map.records.len());
    for (a, b) in parsed.map.records.iter().zip(s.map.records.iter()) {
        assert_eq!((a.space, a.value), (b.space, b.value));
    }
    assert_eq!(
        parsed.history.as_ref().map(|h| (&h.base, &h.mapping)),
        s.history.as_ref().map(|h| (&h.base, &h.mapping))
    );
    assert_eq!(parsed.before, s.before);
    assert_eq!(parsed.after, s.after);
    assert_eq!(parsed.total, s.total);
    assert_eq!(parsed.can_change_types, s.can_change_types);
    drop(parsed);
    let bytes = output.len();
    let fingerprint = output
        .iter()
        .fold(0u64, |h, &b| h.wrapping_mul(31).wrapping_add(u64::from(b)));
    drop(output);
    for _ in 0..3 {
        black_box(serialize_state(&raw, &s));
    }
    let start = Instant::now();
    for _ in 0..iterations {
        black_box(serialize_state(black_box(&raw), black_box(&s)));
    }
    println!(
        "{{\"case\":\"{case}\",\"iterations\":{iterations},\"ns\":{},\"bytes\":{bytes},\"fingerprint\":{fingerprint}}}",
        start.elapsed().as_nanos()
    );
}
