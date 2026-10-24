use bald_gc_pre::dense_idx;

#[test]
fn every_bit_position_matches_slow_prefix_counts() {
    let mut state = 0x78_324a_bc91_u64;
    for sample in 0..1024 {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        let word = match sample {
            0 => 0,
            1 => u64::MAX,
            2..66 => 1 << (sample - 2),
            _ => state,
        };
        let words = [0x1234_5678_9abc_def0, word];
        let base = words[0].count_ones();
        let ranks = [0, base, base + word.count_ones()];
        for bit in 0..64 {
            let expected = base + (0..bit).map(|b| ((word >> b) & 1) as u32).sum::<u32>();
            assert_eq!(dense_idx(&words, &ranks, 64 + bit), expected);
            #[cfg(target_arch = "x86_64")]
            if std::arch::is_x86_feature_detected!("popcnt") {
                // SAFETY: guarded by the runtime feature check.
                assert_eq!(unsafe { hardware_rank(&words, &ranks, 64 + bit) }, expected);
            }
        }
    }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "popcnt")]
unsafe fn hardware_rank(words: &[u64], ranks: &[u32], bit: usize) -> u32 {
    dense_idx(words, ranks, bit)
}
