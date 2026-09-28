//! Directly probed merge table with bounded occupancy and bucket prefetch.
use std::marker::PhantomData;

#[derive(Clone, Copy)]
struct Slot {
    pointer: *const u8,
    hash: u64,
    len: u32,
    out: u32,
}

const EMPTY: Slot = Slot {
    pointer: std::ptr::null(),
    hash: 0,
    len: 0,
    out: 0,
};

pub struct Table<'link> {
    slots: Vec<Slot>,
    used: usize,
    lifetime: PhantomData<&'link [u8]>,
}

impl<'link> Table<'link> {
    pub fn with_capacity(entries: usize) -> Self {
        let buckets = entries.saturating_mul(2).max(16).next_power_of_two();
        Self {
            slots: vec![EMPTY; buckets],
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

    #[inline]
    pub(crate) fn get_or_insert<const CHECK_ALIGN: bool>(
        &mut self,
        hash: u64,
        fragment: &'link [u8],
        align: u64,
        local: &mut u64,
    ) -> (u64, bool) {
        let mut index = hash as usize & (self.slots.len() - 1);
        loop {
            let slot = &self.slots[index];
            if slot.pointer.is_null() {
                if self.used >= self.slots.len() * 2 / 3 {
                    self.grow();
                    index = hash as usize & (self.slots.len() - 1);
                    continue;
                }
                let out = bald_arithmetic::align_up_pow2(*local, align);
                *local = out + fragment.len() as u64;
                self.slots[index] = Slot {
                    pointer: fragment.as_ptr(),
                    hash,
                    len: fragment.len() as u32,
                    out: out as u32,
                };
                self.used += 1;
                return (out, true);
            }
            if slot.hash == hash
                && slot.len as usize == fragment.len()
                && (!CHECK_ALIGN || (slot.out as u64) & (align - 1) == 0)
            {
                // SAFETY: stored slices have lifetime 'link, and lengths match.
                let equal = unsafe {
                    if fragment.len() >= 32 {
                        super::long_merge_fragment_equal(
                            slot.pointer,
                            fragment.as_ptr(),
                            fragment.len(),
                        )
                    } else {
                        std::slice::from_raw_parts(slot.pointer, slot.len as usize) == fragment
                    }
                };
                if equal {
                    return (slot.out as u64, false);
                }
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
        for slot in self.slots.iter().filter(|slot| !slot.pointer.is_null()) {
            let mut index = slot.hash as usize & (slots.len() - 1);
            while !slots[index].pointer.is_null() {
                index = (index + 1) & (slots.len() - 1);
            }
            slots[index] = *slot;
        }
        self.slots = slots;
    }
}

#[cfg(test)]
mod tests {
    use super::Table;
    #[test]
    fn hash_collisions_growth_and_empty_fragments_preserve_exact_identity() {
        let data: Vec<Vec<u8>> = (0..100u8).map(|n| vec![n; 97]).collect();
        let mut table = Table::with_capacity(0);
        let mut end = 0;
        for (i, value) in data.iter().enumerate() {
            assert_eq!(
                table.get_or_insert::<false>(7, value, 1, &mut end),
                (i as u64 * 97, true)
            );
        }
        for (i, value) in data.iter().enumerate().rev() {
            assert_eq!(
                table.get_or_insert::<false>(7, value, 1, &mut end),
                (i as u64 * 97, false)
            );
        }
        assert_eq!(
            table.get_or_insert::<false>(7, &[], 1, &mut end),
            (9700, true)
        );
        assert_eq!(
            table.get_or_insert::<false>(7, &[], 1, &mut end),
            (9700, false)
        );
        assert_eq!(end, 9700);
    }
    #[test]
    fn stronger_alignment_does_not_reuse_an_unaligned_fragment() {
        let mut table = Table::with_capacity(1);
        let mut end = 1;
        assert_eq!(
            table.get_or_insert::<false>(9, b"abc", 1, &mut end),
            (1, true)
        );
        assert_eq!(
            table.get_or_insert::<true>(9, b"abc", 8, &mut end),
            (8, true)
        );
        assert_eq!(
            table.get_or_insert::<true>(9, b"abc", 8, &mut end),
            (8, false)
        );
        assert_eq!(
            table.get_or_insert::<false>(9, b"abc", 1, &mut end),
            (1, false)
        );
    }
}
