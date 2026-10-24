use super::*;

fn serial<'a>(
    units: &[Vec<Pub<'a>>],
    cus: &FxHashMap<u64, u32>,
    types: &FxHashMap<u64, u32>,
) -> Vec<(&'a [u8], CuVector)> {
    let mut grouper = Grouper::new(0);
    entries(units, 0..units.len(), cus, types, |_, entry| {
        grouper.add(0, entry.into(), &[entry.value])
    })
    .unwrap();
    grouper
        .symbols
        .into_iter()
        .map(|(_, n, v)| (n, v))
        .collect()
}

#[test]
fn colliding_hashes_still_compare_complete_names() {
    let pubs: Vec<_> = [b"one".as_slice(), b"two", b"one"]
        .into_iter()
        .map(|name| Pub {
            name,
            flags: 0x10,
            unit_offset: 0,
        })
        .collect();
    let all: Vec<_> = pubs
        .iter()
        .enumerate()
        .map(|(ordinal, entry)| Entry {
            local: ordinal as u32,
            hash: 0,
            name: entry.name,
            value: 0x1000_0007,
            shard: 0,
        })
        .collect();
    let mut grouper = Grouper::new(0);
    for entry in &all {
        grouper.add(0, (*entry).into(), &[entry.value]);
    }
    let symbols = grouper.symbols;
    assert_eq!(symbols.len(), 2);
    assert_eq!(symbols[0].1, b"one");
    assert_eq!(symbols[1].1, b"two");
    assert_eq!(symbols[0].2.as_slice(), &[0x1000_0007]);
}

#[test]
fn parallel_grouping_preserves_names_units_flags_and_stale_entries() {
    let names: Vec<Vec<u8>> = (0..257u32).map(|i| i.to_le_bytes().to_vec()).collect();
    // Uneven units, including empty ones, spanning several batches.
    let mut units: Vec<Vec<Pub<'_>>> = Vec::new();
    let mut next = 0usize;
    for unit in 0..30000usize {
        let len = (unit * 37) % 211;
        units.push(
            (next..next + len)
                .map(|i| Pub {
                    name: &names[(i * 53) % names.len()],
                    unit_offset: (i % 101) as u64,
                    flags: (i % 4) as u8,
                })
                .collect(),
        );
        next += len;
    }
    assert!(next > 32 * 65536);
    let cus = (0..60).map(|i| (i, i as u32)).collect();
    let types = (50..90).map(|i| (i, i as u32 + 200)).collect();
    let expected = serial(&units, &cus, &types);
    for threads in [1, 4] {
        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(threads)
            .build()
            .unwrap();
        assert_eq!(
            pool.install(|| collect(units.as_slice(), &cus, &types))
                .unwrap(),
            expected
        );
    }
}

#[test]
fn oversized_unit_index_is_rejected() {
    let units = vec![vec![Pub {
        name: b"x",
        flags: 0,
        unit_offset: 3,
    }]];
    let cus = [(3, 0x0100_0000)].into_iter().collect();
    assert!(collect(units.as_slice(), &cus, &FxHashMap::default()).is_err());
}

#[test]
fn reused_batches_clear_old_names_values_and_offsets() {
    let entry = |name: &'static [u8], value, local| Entry {
        name,
        value,
        local,
        hash: u32::from(name[0]),
        shard: name[0],
    };
    let mut batch = Batch::empty();
    batch.refill(vec![
        entry(b"a", 1, 0),
        entry(b"b", 3, 1),
        entry(b"a", 2, 2),
    ]);
    let pointers = (
        batch.entries.as_ptr(),
        batch.starts.as_ptr(),
        batch.values.as_ptr(),
    );
    batch.refill(vec![entry(b"x", 7, 0), entry(b"x", 8, 1)]);
    assert_eq!(
        (
            batch.entries.as_ptr(),
            batch.starts.as_ptr(),
            batch.values.as_ptr()
        ),
        pointers
    );
    assert_eq!(batch.entries.len(), 1);
    assert_eq!(batch.entries[0].name, b"x");
    assert_eq!(batch.values(0), [7, 8]);
    batch.refill(Vec::new());
    assert!(batch.entries.is_empty());
    assert_eq!(batch.starts, [0]);
    assert!(batch.values.is_empty());
    assert!(batch.shards.iter().all(|&start| start == 0));
    for (len, keys) in [(0, 3), (1, 1), (17, 3), (16384, 3), (1024, 3)] {
        batch.refill(
            (0..len)
                .map(|i| {
                    entry(
                        &[b"a", b"b", b"c"][i % keys][..],
                        i as u32 ^ 0x1234_5678,
                        i as u32,
                    )
                })
                .collect(),
        );
        assert_eq!(batch.starts.last().copied(), Some(len as u32));
        for (index, entry) in batch.entries.iter().enumerate() {
            let expected: Vec<_> = (0..len)
                .filter(|i| b"abc"[i % keys] == entry.name[0])
                .map(|i| i as u32 ^ 0x1234_5678)
                .collect();
            assert_eq!(batch.values(index), expected);
        }
    }
    batch.entries.reserve(65);
    batch.trim(64);
    assert_eq!(batch.entries.capacity(), 0);
}
