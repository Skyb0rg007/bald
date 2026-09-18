//! One observation per fresh-copy block. No adaptive looks or resampling engine.

pub fn median(values: &[f64]) -> f64 {
    assert!(!values.is_empty() && values.iter().all(|x| x.is_finite()));
    let mut values = values.to_vec();
    values.sort_unstable_by(f64::total_cmp);
    let middle = values.len() / 2;
    if values.len().is_multiple_of(2) {
        (values[middle - 1] + values[middle]) / 2.0
    } else {
        values[middle]
    }
}

/// Upper order-statistic rank, with P(Binomial(n, 1/2) >= rank) <= alpha.
/// Work in log space so large sample counts do not underflow the recurrence.
pub fn rank(n: usize, alpha: f64) -> usize {
    assert!(alpha > 0.0 && alpha < 0.5);
    let (mut tail, mut log_probability, mut rank) = (0.0, -(n as f64) * 2.0_f64.ln(), n + 1);
    for i in (0..=n).rev() {
        tail += log_probability.exp();
        if tail > alpha {
            break;
        }
        rank = i;
        log_probability += (i as f64).ln() - ((n - i + 1) as f64).ln();
    }
    rank
}

pub fn bounds(log_ratios: &[f64], alpha: f64) -> (f64, f64, f64) {
    let point = median(log_ratios).exp();
    let rank = rank(log_ratios.len(), alpha);
    if rank > log_ratios.len() {
        return (point, 0.0, f64::INFINITY);
    }
    let mut values = log_ratios.to_vec();
    values.sort_unstable_by(f64::total_cmp);
    (
        point,
        values[values.len() - rank].exp(),
        values[rank - 1].exp(),
    )
}

/// Stable SplitMix64/Fisher-Yates schedule; raw orders are also saved in reports.
pub struct Schedule(pub u64);

impl Schedule {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e3779b97f4a7c15);
        let mut x = self.0;
        x = (x ^ (x >> 30)).wrapping_mul(0xbf58476d1ce4e5b9);
        x = (x ^ (x >> 27)).wrapping_mul(0x94d049bb133111eb);
        x ^ (x >> 31)
    }

    pub fn shuffle<T>(&mut self, values: &mut [T]) {
        for i in (1..values.len()).rev() {
            let bound = i as u64 + 1;
            let zone = u64::MAX - u64::MAX % bound;
            let mut x = self.next();
            while x >= zone {
                x = self.next();
            }
            values.swap(i, (x % bound) as usize);
        }
    }

    pub fn orders(&mut self, arms: usize, rounds: usize) -> Vec<Vec<usize>> {
        assert!(arms >= 2 && rounds.is_multiple_of(2 * arms));
        let mut orders = Vec::new();
        for _ in 0..rounds / (2 * arms) {
            for reverse in [false, true] {
                for start in 0..arms {
                    orders.push(
                        (0..arms)
                            .map(|i| {
                                let index = (start + i) % arms;
                                if reverse { arms - 1 - index } else { index }
                            })
                            .collect(),
                    );
                }
            }
        }
        self.shuffle(&mut orders);
        orders
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn conservative_binomial_tails() {
        // Golden ranks from the former Python gate at its 40-tail family alpha.
        for (n, expected) in [(8, 9), (16, 15), (32, 25), (64, 45), (128, 82)] {
            assert_eq!(rank(n, 0.00125), expected);
        }
        for n in 1..=128 {
            for alpha in [0.05, 0.00125] {
                let r = rank(n, alpha);
                let mut probabilities = vec![2.0_f64.powi(-(n as i32))];
                for i in 1..=n {
                    probabilities.push(probabilities[i - 1] * (n - i + 1) as f64 / i as f64);
                }
                assert!(probabilities[r..].iter().sum::<f64>() <= alpha + 1e-14);
                assert!(probabilities[r - 1..].iter().sum::<f64>() > alpha - 1e-14);
            }
        }
    }

    #[test]
    fn known_effects_and_small_sample_uncertainty() {
        assert!(bounds(&[0.0], 0.00125).2.is_infinite());
        for ratio in [0.9_f64, 1.0, 1.006] {
            let (p, low, high) = bounds(&vec![ratio.ln(); 128], 0.00125);
            for x in [p, low, high] {
                assert!((x - ratio).abs() < 1e-12);
            }
        }
        let mixed: Vec<_> = (0..48)
            .map(|i| {
                if i % 2 == 0 {
                    0.96_f64.ln()
                } else {
                    1.04_f64.ln()
                }
            })
            .collect();
        let (_, low, high) = bounds(&mixed, 0.025);
        assert!((low - 0.96).abs() < 1e-12 && (high - 1.04).abs() < 1e-12);
    }

    #[test]
    fn schedule_balances_positions_and_pair_order() {
        for arms in 2..=5 {
            let orders = Schedule(42).orders(arms, 2 * arms);
            assert_eq!(orders, Schedule(42).orders(arms, 2 * arms));
            for a in 0..arms {
                for position in 0..arms {
                    assert_eq!(orders.iter().filter(|o| o[position] == a).count(), 2);
                }
                for b in 0..arms {
                    if a != b {
                        assert_eq!(
                            orders
                                .iter()
                                .filter(|o| o.iter().position(|x| *x == a)
                                    < o.iter().position(|x| *x == b))
                                .count(),
                            arms
                        );
                    }
                }
            }
        }
    }
}
