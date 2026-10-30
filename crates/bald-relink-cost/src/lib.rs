//! Advisory execution and cache-preparation costs. Never authorizes reuse.
const UNIT: u64 = 1 << 20;
const WORDS: usize = 32;
const MAGIC: u64 = 0x334c4f50444c4142;
pub mod evidence;
use evidence::Evidence;
pub const ENCODED_LEN: usize = WORDS * 8;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Cost {
    pub wall: u64,
    pub cpu: u64,
}
impl Cost {
    pub fn scale(self, numerator: u64, denominator: u64) -> Self {
        let scale = |value: u64| {
            ((u128::from(value) * u128::from(numerator)) / u128::from(denominator.max(1)))
                .min(u128::from(u64::MAX)) as u64
        };
        Self {
            wall: scale(self.wall),
            cpu: scale(self.cpu),
        }
    }
    pub fn plus(self, other: Self) -> Self {
        Self {
            wall: self.wall.saturating_add(other.wall),
            cpu: self.cpu.saturating_add(other.cpu),
        }
    }
    /// Remove a component that the caller accounts for separately.
    pub fn minus(self, other: Self) -> Self {
        Self {
            wall: self.wall.saturating_sub(other.wall),
            cpu: self.cpu.saturating_sub(other.cpu),
        }
    }
    fn max(self, other: Self) -> Self {
        Self {
            wall: self.wall.max(other.wall),
            cpu: self.cpu.max(other.cpu),
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct History {
    pub executable: u64,
    pub arguments: u64,
    pub outcomes: u64,
    pub samples: u64,
    pub full_samples: u64,
    pub cooldown: u64,
    pub skipped: bool,
    pub patch_episode: bool,
    pub full: Cost,
    pub refresh: Cost,
    pub fast: Cost,
    pub cold: Cost,
    pub probe: Cost,
    pub cold_inputs: u64,
    pub evidence: Evidence,
}
impl History {
    /// Charge the next fast opportunity's lost saving, including the full
    /// recovery link that rearms the cache. A Laplace prior avoids treating
    /// an unseen fast link as impossible. Require savings in wall AND CPU.
    pub fn skip_pays(&self, work: u64, probe: Cost, unchanged_work: u64) -> bool {
        if self.samples < 3 || self.cooldown != 0 {
            return false;
        }
        let early = !self.patch_episode && self.full_samples < 8 && self.outcomes == 0;
        let patches = self.outcomes.count_ones();
        let early_patch = self.patch_episode
            && patches < 8
            && (self.outcomes.trailing_ones() >= 3 || (self.skipped && patches >= 3));
        let (full, refresh, prepared, odds) = if early {
            // Require three real preparations and no fast opportunity. Use
            // the entire recent cost envelope and a Beta(2,2) reuse prior:
            // two unseen fast and two unseen full outcomes, rather than the
            // mature model's one of each. This retains more recovery risk
            // while only a few observations support the cost estimates.
            if self.full_samples < 3 || self.outcomes != 0 {
                return false;
            }
            let (low, high, refresh_low, refresh_high) = self.evidence.bounds(work);
            (
                high,
                refresh_high,
                low.plus(refresh_low),
                (2, self.samples + 4),
            )
        } else {
            let full = self.full.scale(work, UNIT);
            let refresh = self.refresh.scale(work, UNIT);
            (
                full,
                refresh,
                full.plus(refresh),
                (u64::from(self.outcomes.count_ones()) + 1, self.samples + 2),
            )
        };
        // An early speculative census must not start from a zero-cost guess.
        // Reserve a quarter of full execution until inspection is measured.
        let probe = if (early || early_patch) && self.probe == Cost::default() {
            probe.max(full.scale(1, 4))
        } else {
            probe
        };
        let fast = self.fast.scale(work, UNIT);
        let fast = if self.patch_episode {
            // Every one of three consecutive measured patches must be slow.
            // Missing samples and a cheap outlier keep this lower bound low.
            let low = self.evidence.bounds(work).0;
            Cost {
                wall: low.wall.min(fast.wall),
                cpu: low.cpu.min(fast.cpu),
            }
        } else {
            fast
        };
        // Before a cold observation, reserve 5% of full execution for model
        // error. Keep this allowance even after observing faster cold links.
        let cold = full.scale(105, 100).max(self.cold.scale(work, UNIT));
        let recovery = full.plus(refresh).minus(fast).scale(odds.0, odds.1);
        let reuse = full.scale(unchanged_work, work);
        let margin = refresh.scale(1, 4).plus(Cost {
            wall: 50_000,
            cpu: 50_000,
        });
        let skipped = cold.plus(recovery).plus(reuse).plus(probe).plus(margin);
        // Once a patch succeeds, its cost takes precedence over stale full-
        // preparation costs, including when the broad patch is cheap.
        let full_heavy = !self.patch_episode
            && (early || self.full_samples >= 8)
            && prepared.wall > skipped.wall
            && prepared.cpu > skipped.cpu;
        // A successful patch is an observation, not proof that patching pays.
        // A real full-execution sample is mandatory. The mature eight-sample
        // fallback remains available when early cost evidence is inconclusive.
        let patch_heavy = (early_patch || (self.samples >= 8 && self.outcomes.count_ones() >= 8))
            && self.full.wall != 0
            && self.full.cpu != 0
            && fast.wall > skipped.wall
            && fast.cpu > skipped.cpu;
        full_heavy || patch_heavy
    }

    pub fn observe(&mut self, work: u64, execution: Cost, refresh: Cost, fast: bool, cold: bool) {
        let rate = execution.scale(UNIT, work);
        let average = |old: Cost, new: Cost| {
            if old == Cost::default() {
                new
            } else {
                old.scale(3, 4).plus(new.scale(1, 4))
            }
        };
        if fast {
            if !self.patch_episode || self.skipped {
                self.evidence = Evidence::default();
            }
            self.patch_episode = true;
            self.evidence.observe(
                rate,
                Cost::default(),
                u64::from(self.outcomes.trailing_ones()),
            );
            self.fast = average(self.fast, rate);
        } else if cold {
            self.cold = average(self.cold, rate);
        } else {
            if self.patch_episode {
                self.evidence = Evidence::default();
            }
            self.patch_episode = false;
            let refresh_rate = refresh.scale(UNIT, work);
            self.evidence.observe(rate, refresh_rate, self.full_samples);
            self.full = average(self.full, rate);
            self.refresh = average(self.refresh, refresh_rate);
            self.full_samples = self.full_samples.saturating_add(1).min(64);
        }
        self.outcomes = (self.outcomes << 1) | u64::from(fast);
        self.samples = (self.samples + 1).min(64);
        self.skipped = cold;
        self.cooldown = self.cooldown.saturating_sub(1);
    }

    /// A full recovery is a censored fast opportunity, not evidence that
    /// incremental linking was useless. Reset confidence on this phase shift.
    pub fn record_recovery(&mut self) {
        self.samples = 1;
        self.outcomes = 1;
        self.full_samples = 0;
        self.evidence = Evidence::default();
        self.patch_episode = false;
        self.cooldown = 0;
    }

    /// Early evidence can improve as new preparations arrive. Its failed
    /// probe must never postpone the established eight-sample fallback.
    pub fn defer_probe(&mut self) {
        self.cooldown = if self.full_samples < 8 {
            (8 - self.full_samples).min(2)
        } else {
            8
        };
    }

    pub fn record_probe(&mut self, work: u64, cost: Cost) {
        self.probe = cost.scale(UNIT, work);
    }
    pub fn probe_cost(&self, work: u64) -> Cost {
        self.probe.scale(work, UNIT)
    }

    pub fn encode(&self) -> Vec<u8> {
        let words = [
            MAGIC,
            self.executable,
            self.arguments,
            self.outcomes,
            self.samples,
            self.full_samples,
            self.cooldown,
            u64::from(self.skipped) | (u64::from(self.patch_episode) << 1),
            self.full.wall,
            self.full.cpu,
            self.refresh.wall,
            self.refresh.cpu,
            self.fast.wall,
            self.fast.cpu,
            self.cold.wall,
            self.cold.cpu,
            self.probe.wall,
            self.probe.cpu,
            self.cold_inputs,
        ];
        let mut bytes = Vec::with_capacity(ENCODED_LEN);
        for word in words.into_iter().chain(self.evidence.words()) {
            bytes.extend_from_slice(&word.to_le_bytes());
        }
        bytes.extend_from_slice(&checksum(&bytes).to_le_bytes());
        bytes
    }

    pub fn decode(bytes: &[u8], executable: u64, arguments: u64) -> Option<Self> {
        if bytes.len() != ENCODED_LEN {
            return None;
        }
        let word = |i: usize| u64::from_le_bytes(bytes[i * 8..i * 8 + 8].try_into().unwrap());
        let evidence = Evidence::decode(|index| word(19 + index));
        if word(0) != MAGIC
            || word(1) != executable
            || word(2) != arguments
            || word(31) != checksum(&bytes[..31 * 8])
            || word(4) > 64
            || word(5) > word(4)
            || word(6) > 8
            || word(7) > 3
            || (word(4) < 64 && word(3) >> word(4) != 0)
        {
            return None;
        }
        Some(Self {
            executable,
            arguments,
            outcomes: word(3),
            samples: word(4),
            full_samples: word(5),
            cooldown: word(6),
            skipped: word(7) & 1 != 0,
            patch_episode: word(7) & 2 != 0,
            full: Cost {
                wall: word(8),
                cpu: word(9),
            },
            refresh: Cost {
                wall: word(10),
                cpu: word(11),
            },
            fast: Cost {
                wall: word(12),
                cpu: word(13),
            },
            cold: Cost {
                wall: word(14),
                cpu: word(15),
            },
            probe: Cost {
                wall: word(16),
                cpu: word(17),
            },
            cold_inputs: word(18),
            evidence,
        })
    }
}
fn checksum(bytes: &[u8]) -> u64 {
    bytes.iter().fold(0xcbf29ce484222325, |h, b| {
        (h ^ u64::from(*b)).wrapping_mul(0x100000001b3)
    })
}

pub fn work(bytes: u64, files: usize) -> u64 {
    bytes
        .saturating_add((files as u64).saturating_mul(4096))
        .max(1)
}
