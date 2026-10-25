use bald_pdb_index::index::{Entry, compare, hash_stream};
use bald_pdb_model::hash_string_v1;

fn reference(entries: &[Entry<'_>]) -> Vec<u8> {
    let mut records: Vec<_> = entries.iter().collect();
    records.sort_unstable_by(|a, b| {
        let bucket = |e: &Entry<'_>| hash_string_v1(e.name) % 4096;
        bucket(a)
            .cmp(&bucket(b))
            .then_with(|| compare(a.name, b.name, a.name.is_ascii() && b.name.is_ascii()))
            .then(a.offset.cmp(&b.offset))
    });
    let mut bitmap = [0u32; 129];
    let mut buckets = Vec::new();
    let mut out = vec![0; 16];
    let mut previous = None;
    for (i, record) in records.iter().enumerate() {
        let bucket = hash_string_v1(record.name) as usize % 4096;
        if previous != Some(bucket) {
            bitmap[bucket / 32] |= 1 << (bucket % 32);
            buckets.extend_from_slice(&(i as u32 * 12).to_le_bytes());
            previous = Some(bucket);
        }
        out.extend_from_slice(&(record.offset + 1).to_le_bytes());
        out.extend_from_slice(&1u32.to_le_bytes());
    }
    let record_size = (out.len() - 16) as u32;
    let header = [
        u32::MAX,
        0xeffe0000u32 + 19990810,
        record_size,
        516 + buckets.len() as u32,
    ];
    for (field, value) in out[..16].as_chunks_mut::<4>().0.iter_mut().zip(header) {
        field.copy_from_slice(&value.to_le_bytes());
    }
    for word in bitmap {
        out.extend_from_slice(&word.to_le_bytes());
    }
    out.extend(buckets);
    out
}

#[test]
fn bucket_partition_preserves_exact_gsi_bytes() {
    for threads in [1, 4] {
        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(threads)
            .build()
            .unwrap();
        pool.install(|| {
            for count in [0, 1, 32, 16_383, 16_384, 16_385, 65_536] {
                for shape in 0..4 {
                    let names: Vec<Vec<u8>> = (0..count)
                        .map(|i| match shape {
                            0 => format!("prefix_{}", i * 7919 % count).into_bytes(),
                            1 => vec![b'A'],
                            2 => format!("{}a{:08x}", "scope".repeat(32), i % 257).into_bytes(),
                            _ => {
                                let mut bytes = format!("{:08x}", i * 7919 % count).into_bytes();
                                if i % 7 == 0 {
                                    bytes.push(0xff);
                                }
                                bytes
                            }
                        })
                        .collect();
                    let mut entries: Vec<_> = names
                        .iter()
                        .enumerate()
                        .map(|(i, name)| Entry {
                            name,
                            offset: ((count - i) * 4) as u32,
                        })
                        .collect();
                    let expected = reference(&entries);
                    for _ in 0..2 {
                        assert_eq!(
                            hash_stream(&entries).unwrap(),
                            expected,
                            "threads={threads} count={count} shape={shape}"
                        );
                        entries.reverse();
                    }
                }
            }
            assert!(
                hash_stream(&[Entry {
                    name: b"overflow",
                    offset: u32::MAX
                }])
                .is_err()
            );
        });
    }
}
