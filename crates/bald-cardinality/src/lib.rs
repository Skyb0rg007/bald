//! Distinct-key estimate for reserving large hash tables (merge fragments,
//! symbol names).
//! Inspired by Mold's HyperLogLog sizing; estimates never determine identity.
#[derive(Clone)]
pub struct Cardinality {
    registers: [u8; 512],
}
impl Default for Cardinality {
    fn default() -> Self {
        Self {
            registers: [0; 512],
        }
    }
}
impl Cardinality {
    /// The register a hash updates and the value it offers.
    #[inline]
    pub fn register_of(mut hash: u64) -> (usize, u8) {
        // Fx hashes need avalanching for cardinality estimation, particularly
        // after the caller partitions fragments on a fixed set of hash bits.
        hash = (hash ^ (hash >> 30)).wrapping_mul(0xbf58476d1ce4e5b9);
        hash = (hash ^ (hash >> 27)).wrapping_mul(0x94d049bb133111eb);
        hash ^= hash >> 31;
        (hash as usize & 511, (hash | 511).leading_zeros() as u8 + 1)
    }

    #[inline]
    pub fn insert(&mut self, hash: u64) {
        let (index, value) = Self::register_of(hash);
        let register = &mut self.registers[index];
        *register = (*register).max(value);
    }

    pub fn from_registers(registers: [u8; 512]) -> Self {
        Self { registers }
    }
    pub fn capacity(&self) -> usize {
        let zero = self.registers.iter().filter(|&&r| r == 0).count();
        let sum: f64 = self
            .registers
            .iter()
            // 2^-r is normal and exactly representable for every u8, even
            // registers supplied through from_registers. Construct its biased
            // exponent directly instead of exponentiating 512 times.
            .map(|&r| f64::from_bits((1023 - u64::from(r)) << 52))
            .sum();
        let estimate = (0.7213 / (1.0 + 1.079 / 512.0)) * 512.0 * 512.0 / sum;
        let estimate = if estimate <= 2.5 * 512.0 && zero != 0 {
            512.0 * (512.0 / zero as f64).ln()
        } else {
            estimate
        };
        // Leave room for estimator error; the table still grows on demand.
        (estimate * 1.1).ceil() as usize
    }
}
#[cfg(test)]
mod tests {
    use super::Cardinality;
    use std::hash::Hasher;
    #[test]
    fn duplicates_and_distinct_streams() {
        for n in [0, 1, 100, 10_000, 100_000] {
            let mut sketch = Cardinality::default();
            for value in 0..n {
                let mut h = rustc_hash::FxHasher::default();
                h.write_u64(value);
                for _ in 0..3 {
                    sketch.insert(h.finish());
                }
            }
            let estimate = sketch.capacity();
            if n == 0 {
                assert_eq!(estimate, 0);
            } else {
                assert!(
                    (n as f64 * 0.8..=n as f64 * 1.3 + 1.0).contains(&(estimate as f64)),
                    "{n}: {estimate}"
                );
            }
        }
    }
    #[test]
    fn shard_conditioned_hashes_keep_useful_estimates() {
        let mut sketches = vec![Cardinality::default(); 32];
        let mut counts = [0usize; 32];
        for value in 0..100_000u64 {
            let mut h = rustc_hash::FxHasher::default();
            h.write(format!("debug::Type<{value}>::method").as_bytes());
            let hash = h.finish();
            let shard = (hash >> 32) as usize & 31;
            counts[shard] += 1;
            sketches[shard].insert(hash);
            sketches[shard].insert(hash);
        }
        for (sketch, count) in sketches.iter().zip(counts) {
            let estimate = sketch.capacity();
            assert!(
                (count * 8 / 10..=count * 13 / 10).contains(&estimate),
                "{count}: {estimate}"
            );
        }
    }

    #[test]
    fn capacities_match_exponentiation_for_full_register_range() {
        let reference = |registers: &[u8; 512]| {
            let zero = registers.iter().filter(|&&r| r == 0).count();
            let sum: f64 = registers.iter().map(|&r| 2f64.powi(-i32::from(r))).sum();
            let estimate = (0.7213 / (1.0 + 1.079 / 512.0)) * 512.0 * 512.0 / sum;
            let estimate = if estimate <= 2.5 * 512.0 && zero != 0 {
                512.0 * (512.0 / zero as f64).ln()
            } else {
                estimate
            };
            (estimate * 1.1).ceil() as usize
        };
        for value in 0..=255 {
            let mut registers = [value; 512];
            assert_eq!(
                Cardinality::from_registers(registers).capacity(),
                reference(&registers)
            );
            registers[0] = 0;
            assert_eq!(
                Cardinality::from_registers(registers).capacity(),
                reference(&registers)
            );
        }
        let mut seed = 0x9e37_79b9_7f4a_7c15u64;
        for case in 0..1024 {
            let registers = std::array::from_fn(|i| {
                seed ^= seed << 13;
                seed ^= seed >> 7;
                seed ^= seed << 17;
                // Include sparse sketches and the small-range correction's
                // transition, as well as arbitrary caller-supplied bytes.
                if i < case % 513 {
                    0
                } else {
                    (seed % (1 + case % 256) as u64) as u8
                }
            });
            assert_eq!(
                Cardinality::from_registers(registers).capacity(),
                reference(&registers),
                "case={case}"
            );
        }
    }
}
