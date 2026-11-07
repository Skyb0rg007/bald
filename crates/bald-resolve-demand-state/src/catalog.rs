//! Immutable keyed names shared by independent demand scans.
use rustc_hash::FxHashMap;

#[derive(Clone)]
pub struct Names {
    pub slots: FxHashMap<(u64, usize), usize>,
    pub bloom: Vec<u64>,
    pub mask: u64,
}
impl Names {
    pub fn insert(&mut self, confirm: u64, len: usize) -> usize {
        let bit = confirm & self.mask;
        self.bloom[(bit / 64) as usize] |= 1 << (bit % 64);
        let next = self.slots.len();
        *self.slots.entry((confirm, len)).or_insert(next)
    }
}
