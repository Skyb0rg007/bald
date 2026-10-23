use bald_pdb_globals::globals::GlobalsHash;
use bald_pdb_index::index::{Entry, hash_stream};
use bald_pdb_model::hash_string_v1;

fn scalar_stream(entries: &[Entry<'_>]) -> Vec<u8> {
    let mut rows: Vec<_> = entries
        .iter()
        .map(|e| (hash_string_v1(e.name) % 4096, e))
        .collect();
    rows.sort_unstable_by(|(ab, a), (bb, b)| {
        ab.cmp(bb)
            .then(a.name.len().cmp(&b.name.len()))
            .then_with(|| {
                if a.name.is_ascii() && b.name.is_ascii() {
                    a.name
                        .to_ascii_lowercase()
                        .cmp(&b.name.to_ascii_lowercase())
                } else {
                    a.name.cmp(b.name)
                }
            })
            .then(a.offset.cmp(&b.offset))
    });
    let mut bitmap = [0u32; 129];
    let mut starts = Vec::new();
    let mut words = Vec::new();
    let mut previous = None;
    for (i, (bucket, e)) in rows.iter().enumerate() {
        if previous != Some(*bucket) {
            bitmap[*bucket as usize / 32] |= 1 << (*bucket % 32);
            starts.push(i as u32 * 12);
            previous = Some(*bucket);
        }
        words.extend([e.offset + 1, 1]);
    }
    [
        u32::MAX,
        0xeffe0000 + 19990810,
        (entries.len() * 8) as u32,
        516 + (starts.len() * 4) as u32,
    ]
    .into_iter()
    .chain(words)
    .chain(bitmap)
    .chain(starts)
    .flat_map(u32::to_le_bytes)
    .collect()
}

#[test]
fn full_and_incremental_hash_records_match_scalar_wire_format() {
    for count in [0, 1, 32, 4097, 65536] {
        let mut names: Vec<_> = (0..count)
            .map(|i| {
                let mut name = format!("symbol_{:08x}", i * 7919).into_bytes();
                if i % 11 == 0 {
                    name[0] = 0xff;
                }
                name
            })
            .collect();
        names.extend([
            b"".to_vec(),
            b"foo".to_vec(),
            b"Foo".to_vec(),
            b"foo".to_vec(),
        ]);
        let entries: Vec<_> = names
            .iter()
            .enumerate()
            .map(|(i, name)| Entry {
                name,
                offset: if i == 0 {
                    u32::MAX - 1
                } else if i == 1 {
                    0
                } else {
                    (i * 37) as u32
                },
            })
            .collect();
        let expected = scalar_stream(&entries);
        assert_eq!(hash_stream(&entries).unwrap(), expected);
        assert_eq!(
            GlobalsHash::parse(&expected).unwrap().encode().unwrap(),
            expected
        );
    }
    let empty = scalar_stream(&[]);
    assert_eq!(hash_stream(&[]).unwrap(), empty);
    assert_eq!(GlobalsHash::parse(&empty).unwrap().encode().unwrap(), empty);
    assert!(
        hash_stream(&[Entry {
            name: b"bad",
            offset: u32::MAX
        }])
        .is_err()
    );
    // A valid one-based wire offset becomes u32::MAX - 1 in memory.
    let mut invalid = scalar_stream(&[Entry {
        name: b"bad",
        offset: 0,
    }]);
    invalid[16..20].fill(0);
    assert!(GlobalsHash::parse(&invalid).is_err());
}
