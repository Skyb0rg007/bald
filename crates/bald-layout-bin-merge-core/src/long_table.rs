//! Directly probed merge table with bounded occupancy and bucket prefetch.
use std::marker::PhantomData;

/// One distinct fragment. Equal 128-bit hashes and lengths identify equal
/// bytes, so a probe never reads either fragment's bytes. Occupancy lives in
/// a separate bitmap: retaining the fragment pointer only as an empty-slot
/// marker cost eight bytes per slot without contributing to its identity.
#[derive(Clone, Copy)]
#[repr(C)]
struct Slot {
    hash: u64,
    hash2: u64,
    len: u32,
    out: u32,
}

const EMPTY: Slot = Slot {
    hash: 0,
    hash2: 0,
    len: 0,
    out: 0,
};

const _: [(); 24] = [(); std::mem::size_of::<Slot>()];

pub struct Table<'link> {
    slots: Vec<Slot>,
    occupied: Vec<u64>,
    used: usize,
    lifetime: PhantomData<&'link [u8]>,
}

impl<'link> Table<'link> {
    pub fn with_capacity(entries: usize) -> Self {
        let buckets = entries.saturating_mul(2).max(16).next_power_of_two();
        Self {
            slots: vec![EMPTY; buckets],
            occupied: vec![0; buckets.div_ceil(64)],
            used: 0,
            lifetime: PhantomData,
        }
    }

    #[inline]
    pub(crate) fn prefetch(&self, hash: u64) {
        #[cfg(target_arch = "x86_64")]
        // SAFETY: the masked index is inside this live allocation. The hint
        // does not dereference a fragment or mutate the table.
        unsafe {
            core::arch::x86_64::_mm_prefetch(
                self.slots
                    .as_ptr()
                    .add(hash as usize & (self.slots.len() - 1))
                    .cast(),
                core::arch::x86_64::_MM_HINT_T0,
            );
        }
        #[cfg(not(target_arch = "x86_64"))]
        let _ = hash;
    }

    /// The output offset of `fragment`, whose scan hashes are `(hash, hash2)`,
    /// and whether this call placed it.
    #[inline]
    pub(crate) fn get_or_insert<const CHECK_ALIGN: bool>(
        &mut self,
        (hash, hash2): (u64, u64),
        fragment: &'link [u8],
        align: u64,
        local: &mut u64,
    ) -> (u64, bool) {
        let mut index = hash as usize & (self.slots.len() - 1);
        loop {
            if self.occupied[index / 64] & (1 << (index % 64)) == 0 {
                if self.used >= self.slots.len() * 2 / 3 {
                    self.grow();
                    index = hash as usize & (self.slots.len() - 1);
                    continue;
                }
                let out = bald_arithmetic::align_up_pow2(*local, align);
                *local = out + fragment.len() as u64;
                self.slots[index] = Slot {
                    hash,
                    hash2,
                    len: fragment.len() as u32,
                    out: out as u32,
                };
                self.occupied[index / 64] |= 1 << (index % 64);
                self.used += 1;
                return (out, true);
            }
            let slot = &self.slots[index];
            if slot.hash == hash
                && slot.hash2 == hash2
                && slot.len as usize == fragment.len()
                && (!CHECK_ALIGN || (slot.out as u64) & (align - 1) == 0)
            {
                return (slot.out as u64, false);
            }
            index = (index + 1) & (self.slots.len() - 1);
        }
    }

    #[cold]
    fn grow(&mut self) {
        let mut slots = vec![
            EMPTY;
            self.slots
                .len()
                .checked_mul(2)
                .expect("merge table too large")
        ];
        let mut occupied = vec![0u64; slots.len().div_ceil(64)];
        for (old, slot) in self.slots.iter().enumerate() {
            if self.occupied[old / 64] & (1 << (old % 64)) == 0 {
                continue;
            }
            let mut index = slot.hash as usize & (slots.len() - 1);
            while occupied[index / 64] & (1 << (index % 64)) != 0 {
                index = (index + 1) & (slots.len() - 1);
            }
            slots[index] = *slot;
            occupied[index / 64] |= 1 << (index % 64);
        }
        self.slots = slots;
        self.occupied = occupied;
    }
}

#[cfg(test)]
mod tests {
    use super::Table;
    #[test]
    fn occupancy_does_not_reserve_hash_length_or_offset_values() {
        let mut table = Table::with_capacity(0);
        let mut end = u64::from(u32::MAX);
        assert_eq!(
            table.get_or_insert::<false>((0, 0), &[], 1, &mut end),
            (end, true)
        );
        assert_eq!(
            table.get_or_insert::<false>((0, 0), &[], 1, &mut end),
            (end, false)
        );
        for n in 1..100 {
            table.get_or_insert::<false>((0, n), b"x", 1, &mut 0);
        }
        assert_eq!(
            table.get_or_insert::<false>((0, 0), &[], 1, &mut end),
            (end, false)
        );
    }

    fn hashes(bytes: &[u8]) -> (u64, u64) {
        use std::hash::Hasher;
        let mut h = rustc_hash::FxHasher::default();
        h.write(bytes);
        (h.finish(), super::super::merge_hash2(bytes))
    }
    #[test]
    fn growth_and_empty_fragments_preserve_identity() {
        let data: Vec<Vec<u8>> = (0..100u8).map(|n| vec![n; 97]).collect();
        let mut table = Table::with_capacity(0);
        let mut end = 0;
        for (i, value) in data.iter().enumerate() {
            assert_eq!(
                table.get_or_insert::<false>(hashes(value), value, 1, &mut end),
                (i as u64 * 97, true)
            );
        }
        for (i, value) in data.iter().enumerate().rev() {
            assert_eq!(
                table.get_or_insert::<false>(hashes(value), value, 1, &mut end),
                (i as u64 * 97, false)
            );
        }
        let empty: &[u8] = &[];
        assert_eq!(
            table.get_or_insert::<false>(hashes(empty), empty, 1, &mut end),
            (9700, true)
        );
        assert_eq!(
            table.get_or_insert::<false>(hashes(empty), empty, 1, &mut end),
            (9700, false)
        );
        assert_eq!(end, 9700);
    }
    #[test]
    fn a_first_hash_collision_is_resolved_by_the_second() {
        // Equal first hashes and lengths with different second hashes stay
        // distinct, probing past each other.
        let data: Vec<Vec<u8>> = (0..10u8).map(|n| vec![n; 40]).collect();
        let mut table = Table::with_capacity(64);
        let mut end = 0;
        for pass in [true, false] {
            for (i, value) in data.iter().enumerate() {
                assert_eq!(
                    table.get_or_insert::<false>((7, hashes(value).1), value, 1, &mut end),
                    (i as u64 * 40, pass)
                );
            }
        }
    }
    #[test]
    fn stronger_alignment_does_not_reuse_an_unaligned_fragment() {
        let mut table = Table::with_capacity(1);
        let mut end = 1;
        let h = hashes(b"abc");
        assert_eq!(
            table.get_or_insert::<false>(h, b"abc", 1, &mut end),
            (1, true)
        );
        assert_eq!(
            table.get_or_insert::<true>(h, b"abc", 8, &mut end),
            (8, true)
        );
        assert_eq!(
            table.get_or_insert::<true>(h, b"abc", 8, &mut end),
            (8, false)
        );
        assert_eq!(
            table.get_or_insert::<false>(h, b"abc", 1, &mut end),
            (1, false)
        );
    }
}
