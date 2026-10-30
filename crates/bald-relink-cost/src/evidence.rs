//! Recent per-work costs for early cold advice. Full preparations and patches
//! use separate episodes. Cold observations preserve the episode that justified
//! them; observing a full preparation or patch can start a new episode.
use crate::{Cost, UNIT};

#[derive(Clone, Debug, Default)]
pub struct Evidence {
    samples: [(Cost, Cost); 3],
}
impl Evidence {
    pub(crate) fn observe(&mut self, full: Cost, refresh: Cost, previous: u64) {
        self.samples[previous as usize % self.samples.len()] = (full, refresh);
    }
    pub(crate) fn bounds(&self, work: u64) -> (Cost, Cost, Cost, Cost) {
        let low = |a: Cost, b: Cost| Cost {
            wall: a.wall.min(b.wall),
            cpu: a.cpu.min(b.cpu),
        };
        let (mut full_low, mut refresh_low) = self.samples[0];
        let (mut full_high, mut refresh_high) = self.samples[0];
        for &(full, refresh) in &self.samples[1..] {
            full_low = low(full_low, full);
            full_high = full_high.max(full);
            refresh_low = low(refresh_low, refresh);
            refresh_high = refresh_high.max(refresh);
        }
        (
            full_low.scale(work, UNIT),
            full_high.scale(work, UNIT),
            refresh_low.scale(work, UNIT),
            refresh_high.scale(work, UNIT),
        )
    }
    pub(crate) fn words(&self) -> impl Iterator<Item = u64> + '_ {
        self.samples
            .iter()
            .flat_map(|(full, refresh)| [full.wall, full.cpu, refresh.wall, refresh.cpu])
    }
    pub(crate) fn decode(word: impl Fn(usize) -> u64) -> Self {
        Self {
            samples: std::array::from_fn(|i| {
                (
                    Cost {
                        wall: word(4 * i),
                        cpu: word(4 * i + 1),
                    },
                    Cost {
                        wall: word(4 * i + 2),
                        cpu: word(4 * i + 3),
                    },
                )
            }),
        }
    }
}
