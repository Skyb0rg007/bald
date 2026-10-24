use bald_output_gdb_symbols::{Pub, collect};
use rustc_hash::FxHashMap;

#[test]
fn oversized_units_keep_first_name_and_value_order_at_the_cursor_cutoff() {
    for keys in [65535, 65536, 65537] {
        let names: Vec<_> = (0..keys).map(|i| format!("symbol_{i:08}")).collect();
        let units = vec![
            (0..keys * 2)
                .map(|i| Pub {
                    name: names[i % keys].as_bytes(),
                    flags: (i % 4) as u8,
                    unit_offset: (i % 127) as u64,
                })
                .collect(),
        ];
        let cus: FxHashMap<_, _> = (0..127).map(|i| (i, i as u32)).collect();
        let types = FxHashMap::default();
        for threads in [1, 4] {
            let pool = rayon::ThreadPoolBuilder::new()
                .num_threads(threads)
                .build()
                .unwrap();
            let actual = pool
                .install(|| collect(units.as_slice(), &cus, &types))
                .unwrap();
            assert_eq!(actual.len(), keys);
            for (i, (name, values)) in actual.iter().enumerate() {
                let packed = |j: usize| ((j % 4) as u32) << 24 | (j % 127) as u32;
                assert_eq!(*name, names[i].as_bytes());
                assert_eq!(values.as_slice(), [packed(i), packed(i + keys)]);
            }
        }
    }
}
