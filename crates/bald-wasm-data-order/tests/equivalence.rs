mod reference;

use bald_wasm_data_order::data_order::by_output_segment;

#[test]
fn rank_buckets_match_stable_order_for_names_and_tls_keys() {
    let mut state = 0x0078_324a_bc91_u64;
    let prefixes = [".rodata.", ".data.", "custom.", ".tdata.", ".bss."];
    for count in [0, 1, 32, 257, 4096] {
        for seed in 0..128 {
            let keys = (seed * 17 % 1024 + 1).min(count.max(1));
            let names: Vec<_> = (0..keys)
                .map(|i| format!("{}{i}", prefixes[(i * 7 + seed) % 5]))
                .collect();
            let ids: Vec<_> = (0..count)
                .map(|_| {
                    state ^= state << 13;
                    state ^= state >> 7;
                    state ^= state << 17;
                    state as usize % keys
                })
                .collect();
            let key = |r: (usize, usize)| (names[ids[r.1]].as_str(), r.1.is_multiple_of(3));
            let mut actual: Vec<_> = (0..count).map(|i| (0, i)).collect();
            let mut expected = actual.clone();
            let a = by_output_segment(&mut actual, key);
            let b = reference::by_output_segment(&mut expected, key);
            assert_eq!(a, b, "count={count} seed={seed}");
            assert_eq!(actual, expected, "count={count} seed={seed}");
        }
    }
}
