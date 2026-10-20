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
use bald_reloc_records::{CompactRela, Relocations};

/// A non-allocated section's CREL table, validated for size at parse.
pub struct LazyRelocations<'link> {
    pub target: u32,
    bytes: &'link [u8],
    count: usize,
    // An arena-owned view's address, without a lifetime: ObjectFile remains
    // covariant in 'link, as it was for the original retained row pointer.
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

    pub fn decoded(&self, storage: &'link LinkStorage) -> Result<&'link Relocations<'link>> {
        if let Some(decoded) = self.kept() {
            return Ok(decoded);
        }
        let (rows, _) = crate::decoded::retained(storage, self.bytes, self.count)
            .context("invalid CREL relocation table")?;
        let decoded: &'link Relocations<'link> =
            storage.with_arena(|arena| &arena.copy_slice(&[rows])[0]);
        // Concurrent first users may produce equivalent copies, as before.
        self.decoded
            .get_or_init(|| std::ptr::from_ref(decoded) as usize);
        Ok(self.kept().unwrap_or(decoded))
    }

    fn kept(&self) -> Option<&'link Relocations<'link>> {
        // SAFETY: the address names an initialized arena-owned view whose
        // correctly typed rows and metadata both outlive all 'link borrows.
        self.decoded
            .get()
            .map(|&address| unsafe { &*(address as *const Relocations<'link>) })
    }

    pub fn scratch(&self) -> Result<ScratchRelocations<'link>> {
        if let Some(decoded) = self.kept() {
            return Ok(ScratchRelocations::Kept(decoded));
        }
        let mut buffer = SCRATCH.with(|scratch| std::mem::take(&mut scratch.borrow_mut().compact));
        buffer.clear();
        buffer.reserve(self.count);
        match bald_elf_crel::try_decode_compact_into(
            self.bytes,
            &mut buffer.spare_capacity_mut()[..self.count],
        ) {
            Ok(Some(_)) => {
                // SAFETY: complete successful decoding initialized every row.
                unsafe { buffer.set_len(self.count) };
                Ok(ScratchRelocations::Compact(buffer))
            }
            Ok(None) => {
                give_compact(buffer);
                self.full_scratch()
            }
            Err(error) => {
                give_compact(buffer);
                Err(error).context("invalid CREL relocation table")
            }
        }
    }

    fn full_scratch(&self) -> Result<ScratchRelocations<'link>> {
        let mut buffer = SCRATCH.with(|scratch| std::mem::take(&mut scratch.borrow_mut().full));
        buffer.clear();
        buffer.reserve(self.count);
        match bald_elf_crel::decode_into(self.bytes, &mut buffer.spare_capacity_mut()[..self.count])
        {
            Ok(_) => {
                // SAFETY: complete successful original decoding initialized all rows.
                unsafe { buffer.set_len(self.count) };
                Ok(ScratchRelocations::Scratch(buffer))
            }
            Err(error) => {
                give_full(buffer);
                Err(error).context("invalid CREL relocation table")
            }
        }
    }
}

struct Buffers {
    full: Vec<Rela>,
    compact: Vec<CompactRela>,
}
thread_local! {
    static SCRATCH: std::cell::RefCell<Buffers> = const {
        std::cell::RefCell::new(Buffers { full: Vec::new(), compact: Vec::new() })
    };
}

fn give_full(buffer: Vec<Rela>) {
    SCRATCH.with(|scratch| {
        let mut scratch = scratch.borrow_mut();
        if scratch.full.capacity() < buffer.capacity() {
            scratch.full = buffer;
        }
    });
}

fn give_compact(buffer: Vec<CompactRela>) {
    SCRATCH.with(|scratch| {
        let mut scratch = scratch.borrow_mut();
        if scratch.compact.capacity() < buffer.capacity() {
            scratch.compact = buffer;
        }
    });
}

/// The borrowed view returned by `view` cannot outlive these owned scratch rows.
pub enum ScratchRelocations<'link> {
    Kept(&'link Relocations<'link>),
    Scratch(Vec<Rela>),
    Compact(Vec<CompactRela>),
}

impl ScratchRelocations<'_> {
    pub fn view(&self) -> Relocations<'_> {
        match self {
            Self::Kept(rows) => **rows,
            Self::Scratch(rows) => Relocations::Full(rows),
            Self::Compact(rows) => Relocations::Compact(rows),
        }
    }

    pub fn len(&self) -> usize {
        self.view().len()
    }
    pub fn is_empty(&self) -> bool {
        self.view().is_empty()
    }
    pub fn iter(&self) -> bald_reloc_records::iter::Iter<'_> {
        self.view().iter()
    }
}

impl Drop for ScratchRelocations<'_> {
    fn drop(&mut self) {
        match self {
            Self::Kept(_) => {}
            Self::Scratch(buffer) => give_full(std::mem::take(buffer)),
            Self::Compact(buffer) => give_compact(std::mem::take(buffer)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::LazyRelocations;
    use bald_input_storage::LinkStorage;
    use bald_reloc_records::Relocations;

    const TABLE: &[u8] = &[30, 7, 2, 4, 0x7c, 9, 0x7f, 0x8e, 1, 0x7d, 8];

    fn fields(relas: Relocations<'_>) -> Vec<(u64, u32, u32, i64)> {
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
        assert_eq!(fields(lazy.scratch().unwrap().view()), expected);
        assert_eq!(fields(lazy.scratch().unwrap().view()), expected);
        let kept = lazy.decoded(&storage).unwrap();
        assert_eq!(fields(*kept), expected);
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
