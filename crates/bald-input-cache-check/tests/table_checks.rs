use bald_input_cache_check::{blob_check, table_check, table_check_seed};

#[test]
fn shared_keys_preserve_the_original_ordered_wire_checksum() {
    for key_len in [0, 1, 31, 8208, 16416] {
        let keys: Vec<u8> = (0..key_len).map(|i| (i * 37) as u8).collect();
        let common = blob_check(&keys);
        for rotation in 0..5 {
            let tables: Vec<Vec<u8>> = (0..5)
                .map(|i| {
                    (0..[0, 1, 33, 64, 256][(i + rotation) % 5])
                        .map(|j| (i * 13 + j * 7) as u8)
                        .collect()
                })
                .collect();
            let parts = std::array::from_fn(|i| tables[i].as_slice());
            // Independent pre-existing wire formula, including empty tables.
            let mut legacy = blob_check(&keys);
            for part in parts {
                legacy = legacy.rotate_left(5) ^ blob_check(part);
            }
            assert_eq!(table_check_seed(common, parts), legacy);
            assert_eq!(table_check(&keys, parts), legacy);
        }
    }
}
