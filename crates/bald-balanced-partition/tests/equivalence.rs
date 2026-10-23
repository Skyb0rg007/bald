mod reference;

use bald_balanced_partition::order;

#[test]
fn candidate_tracking_preserves_complete_orders_and_ties() {
    let mut seed = 0x12345678u64;
    for case in 0..800 {
        let count = case % 97;
        let mut utilities = Vec::new();
        for node in 0..count {
            let mut values = Vec::new();
            for _ in 0..case % 19 {
                seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
                values.push(match case % 4 {
                    0 => (seed >> 32) as u32 % 7,
                    1 => (seed >> 32) as u32 % 127,
                    2 => node as u32,
                    _ => (seed >> 32) as u32,
                });
            }
            if case % 5 == 0 {
                values.push(0); // Universal utilities must not contribute gain.
            }
            values.sort_unstable();
            values.dedup();
            utilities.push(values);
        }
        assert_eq!(
            order(&utilities),
            reference::order(&utilities),
            "case {case}"
        );
    }
}
