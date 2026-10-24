use bald_output_gdb_cu_vector::CuVector;
use bald_output_gdb_hash::symbol_hash;
use bald_output_gdb_symbols::table::{plan, table_size, write};
use std::collections::BTreeMap;

fn check(count: usize, shape: usize) {
    let names: Vec<_> = (0..count).map(|i| format!("name_{i:08}")).collect();
    let vectors: Vec<Vec<u32>> = (0..count)
        .map(|i| {
            let key = match shape {
                0 | 4 => i,
                1 => i % 17,
                _ => 0,
            };
            let len = if shape >= 3 { 40 } else { i % 4 };
            let mut v: Vec<_> = (0..len)
                .map(|j| ((key * 71 + j) as u32) | ((j as u32 % 4) << 28))
                .collect();
            if len > 3 {
                v.extend(v.clone());
            }
            v
        })
        .collect();
    let mut canonical = BTreeMap::<Vec<u32>, u32>::new();
    let mut pool = Vec::new();
    let mut offsets = Vec::new();
    let mut deduped = Vec::new();
    for vector in &vectors {
        let mut values = Vec::new();
        for &value in vector {
            if !values.contains(&value) {
                values.push(value);
            }
        }
        let offset = *canonical.entry(values.clone()).or_insert_with(|| {
            let offset = pool.len() as u32;
            pool.extend_from_slice(&(values.len() as u32).to_le_bytes());
            for value in &values {
                pool.extend_from_slice(&value.to_le_bytes());
            }
            offset
        });
        deduped.push(values);
        offsets.push(offset);
    }
    let mut table = vec![0u8; table_size(count).unwrap() * 8];
    let mask = table.len() / 8 - 1;
    for (i, name) in names.iter().enumerate() {
        let hash = symbol_hash(name.as_bytes()) as usize;
        let mut slot = hash & mask;
        let step = (hash.wrapping_mul(17) & mask) | 1;
        while table[slot * 8..slot * 8 + 8] != [0; 8] {
            slot = (slot + step) & mask;
        }
        let at = slot * 8;
        table[at..at + 4].copy_from_slice(&(pool.len() as u32).to_le_bytes());
        table[at + 4..at + 8].copy_from_slice(&offsets[i].to_le_bytes());
        pool.extend_from_slice(name.as_bytes());
        pool.push(0);
    }
    for threads in [1, 4] {
        let executor = rayon::ThreadPoolBuilder::new()
            .num_threads(threads)
            .build()
            .unwrap();
        executor.install(|| {
            let mut symbols: Vec<_> = names
                .iter()
                .zip(&vectors)
                .map(|(name, values)| {
                    let mut v = CuVector::default();
                    for &value in values {
                        v.push(value);
                    }
                    (name.as_bytes(), v)
                })
                .collect();
            let p = plan(&mut symbols).unwrap();
            let mut actual_table = vec![0xab; p.table_size() * 8];
            let mut actual_pool = vec![0xab; p.pool_size()];
            write(&p, &symbols, &mut actual_table, &mut actual_pool);
            assert_eq!(
                actual_table, table,
                "count={count} shape={shape} threads={threads}"
            );
            assert_eq!(actual_pool, pool);
            for ((_, values), expected) in symbols.iter().zip(&deduped) {
                assert_eq!(values.as_slice(), expected);
            }
        });
    }
}

#[test]
fn symbol_table_and_shared_vectors_match_serial_wire_model() {
    for count in [0, 1, 32, 767, 768, 4095, 4096, 16383, 16384, 16385, 65536] {
        for shape in 0..5 {
            check(count, shape);
        }
    }
}
