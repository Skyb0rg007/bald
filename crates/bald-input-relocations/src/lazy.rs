//! Relocation tables decoded only when a consumer asks for them.
//!
//! DWARF relocations are most of a `-g` link's relocations (Chrome: 90M of
//! 150M CREL records) and have one real consumer: the writer applying them.
//! Decoding them all while parsing cost gigabytes of arena and page faults
//! on the input phase's critical path, including for COMDAT copies that
//! are later discarded unread.

use std::sync::OnceLock;

use anyhow::{Context, Result};
use bald_elf_abi::Rela;
use bald_input_storage::LinkStorage;

/// A non-allocated section's CREL table, validated for size at parse.
pub struct LazyRelocations<'link> {
    /// Section index the relocations apply to.
    pub target: u32,
    bytes: &'link [u8],
    count: usize,
    /// Address of the retained decoded table. Stored without a lifetime so
    /// the table, like the rest of `ObjectFile`, stays covariant in 'link.
    decoded: OnceLock<usize>,
}

impl<'link> LazyRelocations<'link> {
    pub(crate) fn new(target: u32, bytes: &'link [u8], count: usize) -> Self {
        Self {
            target,
            bytes,
            count,
            decoded: OnceLock::new(),
        }
    }

    pub fn count(&self) -> usize {
        self.count
    }

    /// Decode once into the link's arena and keep the result.
    pub fn decoded(&self, storage: &'link LinkStorage) -> Result<&'link [Rela]> {
        if let Some(decoded) = self.kept() {
            return Ok(decoded);
        }
        let out = storage.with_arena(|arena| arena.slice_uninit::<Rela>(self.count));
        bald_elf_crel::decode_into(self.bytes, out).context("invalid CREL relocation table")?;
        // SAFETY: decode_into initialized every record.
        let decoded: &'link [Rela] = unsafe { &*(out as *mut [_] as *const [Rela]) };
        // A concurrent first use may also have decoded; either copy is equal.
        self.decoded.get_or_init(|| decoded.as_ptr() as usize);
        Ok(self.kept().unwrap_or(decoded))
    }

    fn kept(&self) -> Option<&'link [Rela]> {
        // SAFETY: the address names `count` initialized records in link
        // storage, which outlives 'link borrows of this table.
        self.decoded.get().map(|&address| unsafe {
            std::slice::from_raw_parts(address as *const Rela, self.count)
        })
    }

    /// Decode into a reused per-thread buffer without retaining the records.
    pub fn scratch(&self) -> Result<ScratchRelocations<'link>> {
        if let Some(decoded) = self.kept() {
            return Ok(ScratchRelocations::Kept(decoded));
        }
        let mut buffer = SCRATCH.with(|scratch| std::mem::take(&mut *scratch.borrow_mut()));
        buffer.clear();
        buffer.reserve(self.count);
        let result =
            bald_elf_crel::decode_into(self.bytes, &mut buffer.spare_capacity_mut()[..self.count]);
        match result {
            Ok(_) => {
                // SAFETY: decode_into initialized the first `count` records.
                unsafe { buffer.set_len(self.count) };
                Ok(ScratchRelocations::Scratch(buffer))
            }
            Err(error) => {
                SCRATCH.with(|scratch| *scratch.borrow_mut() = buffer);
                Err(error).context("invalid CREL relocation table")
            }
        }
    }
}

thread_local! {
    static SCRATCH: std::cell::RefCell<Vec<Rela>> = const { std::cell::RefCell::new(Vec::new()) };
}

/// Relocations borrowed from a retained table or decoded into this thread's
/// scratch buffer, which is returned for reuse when dropped.
pub enum ScratchRelocations<'link> {
    Kept(&'link [Rela]),
    Scratch(Vec<Rela>),
}

impl std::ops::Deref for ScratchRelocations<'_> {
    type Target = [Rela];

    fn deref(&self) -> &[Rela] {
        match self {
            Self::Kept(relocations) => relocations,
            Self::Scratch(relocations) => relocations,
        }
    }
}

impl Drop for ScratchRelocations<'_> {
    fn drop(&mut self) {
        if let Self::Scratch(buffer) = self {
            let buffer = std::mem::take(buffer);
            // Keep the larger buffer if a nested use left one behind.
            SCRATCH.with(|scratch| {
                let mut scratch = scratch.borrow_mut();
                if scratch.capacity() < buffer.capacity() {
                    *scratch = buffer;
                }
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::LazyRelocations;
    use bald_input_storage::LinkStorage;

    const TABLE: &[u8] = &[30, 7, 2, 4, 0x7c, 9, 0x7f, 0x8e, 1, 0x7d, 8];

    fn fields(relas: &[bald_elf_abi::Rela]) -> Vec<(u64, u32, u32, i64)> {
        relas
            .iter()
            .map(|r| (r.r_offset, r.sym(), r.rtype(), r.r_addend))
            .collect()
    }

    #[test]
    fn scratch_and_retained_decodes_agree() {
        let storage = LinkStorage::new();
        let lazy = LazyRelocations::new(3, TABLE, 3);
        let expected = [(0, 2, 4, -4), (4, 1, 4, -4), (72, 1, 1, 4)];
        // Scratch decoding leaves nothing retained, and repeats identically.
        assert_eq!(fields(&lazy.scratch().unwrap()), expected);
        assert_eq!(fields(&lazy.scratch().unwrap()), expected);
        let kept = lazy.decoded(&storage).unwrap();
        assert_eq!(fields(kept), expected);
        assert!(std::ptr::eq(lazy.decoded(&storage).unwrap(), kept));
        assert!(matches!(
            lazy.scratch().unwrap(),
            super::ScratchRelocations::Kept(relas) if std::ptr::eq(relas, kept)
        ));
    }

    #[test]
    fn malformed_tables_fail_on_use() {
        let storage = LinkStorage::new();
        let lazy = LazyRelocations::new(3, &[12, 7, 0x80], 1);
        assert!(lazy.scratch().is_err());
        assert!(lazy.decoded(&storage).is_err());
    }
}
