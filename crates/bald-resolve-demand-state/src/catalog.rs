//! Immutable keyed names shared by independent demand scans.
use rustc_hash::FxHashMap;

#[derive(Clone)]
pub struct Names {
    pub slots: FxHashMap<(u64, usize), usize>,
    pub bloom: Vec<u64>,
    pub mask: u64,
}
impl Names {
    #[inline(always)]
    pub fn may_contain(&self, confirm: u64) -> bool {
        let bit = confirm & self.mask;
        self.bloom.get((bit / 64) as usize).is_some_and(|word| word & (1 << (bit % 64)) != 0)
    }
    #[inline]
    pub fn find(&self, confirm: u64, len: usize) -> Option<usize> {
        if !self.may_contain(confirm) {
            return None;
        }
        self.slots.get(&(confirm, len)).copied()
    }
    /// Rebuild the membership filter while retaining stable name slots.
    pub fn resize_bloom(&mut self, bits: usize) {
        self.bloom = vec![0; bits / 64];
        self.mask = bits as u64 - 1;
        for &(confirm, _) in self.slots.keys() {
            let bit = confirm & self.mask;
            self.bloom[(bit / 64) as usize] |= 1 << (bit % 64);
        }
    }
    pub fn insert(&mut self, confirm: u64, len: usize) -> usize {
        let bit = confirm & self.mask;
        self.bloom[(bit / 64) as usize] |= 1 << (bit % 64);
        let next = self.slots.len();
        *self.slots.entry((confirm, len)).or_insert(next)
    }
}
