//! The Mach-O output string table: one offset per distinct string.

use anyhow::{Context, Result};
use rustc_hash::FxHashMap;

/// One offset per distinct name in the string table.
#[derive(Default)]
pub struct InternedNames {
    primary: FxHashMap<u64, u64>,
    collisions: Vec<NameCollision>,
}

impl InternedNames {
    /// Room for `count` more names without regrowing.
    pub fn reserve(&mut self, count: usize) {
        self.primary.reserve(count);
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
struct NameCollision {
    hash: u64,
    offset: u32,
    len: u32,
}

const _: [(); 16] = [(); std::mem::size_of::<NameCollision>()];

pub fn intern(strtab: &mut Vec<u8>, names: &mut InternedNames, name: &[u8]) -> Result<u32> {
    if name.is_empty() {
        return Ok(0);
    }
    intern_hashed(strtab, names, name, bald_name_table::hash_bytes(name))
}

pub fn intern_hashed(
    strtab: &mut Vec<u8>,
    names: &mut InternedNames,
    name: &[u8],
    hash: u64,
) -> Result<u32> {
    if let Some(&packed) = names.primary.get(&hash) {
        let offset = u32::try_from(packed & u64::from(u32::MAX))
            .expect("masked string-table offset fits u32");
        let len = u32::try_from(packed >> 32).expect("packed name length fits u32");
        let start = usize::try_from(offset).context("Mach-O string-table offset exceeds usize")?;
        let len = usize::try_from(len).context("Mach-O symbol-name length exceeds usize")?;
        if strtab[start..start + len] == *name {
            return Ok(offset);
        }
        for collision in &names.collisions {
            let start = usize::try_from(collision.offset)
                .context("Mach-O string-table offset exceeds usize")?;
            let len = usize::try_from(collision.len)
                .context("Mach-O symbol-name length exceeds usize")?;
            if collision.hash == hash && strtab[start..start + len] == *name {
                return Ok(collision.offset);
            }
        }
    }
    let offset = u32::try_from(strtab.len()).context("Mach-O string table exceeds 4 GiB")?;
    let name_len = u32::try_from(name.len()).context("Mach-O symbol name exceeds 4 GiB")?;
    let new_size = strtab
        .len()
        .checked_add(name.len())
        .and_then(|size| size.checked_add(1))
        .context("Mach-O string-table size overflows usize")?;
    u32::try_from(new_size).context("Mach-O string table exceeds 4 GiB")?;
    strtab.extend_from_slice(name);
    strtab.push(0);
    let packed = (u64::from(name_len) << 32) | u64::from(offset);
    match names.primary.entry(hash) {
        std::collections::hash_map::Entry::Vacant(slot) => {
            slot.insert(packed);
        }
        std::collections::hash_map::Entry::Occupied(_) => {
            names.collisions.push(NameCollision {
                hash,
                offset,
                len: name_len,
            });
        }
    }
    Ok(offset)
}

/// Strings `emit` has placed but not yet copied: their offsets run on from
/// the committed table, in order, so a lookup is a binary search.
pub struct Pending<'s> {
    committed: usize,
    end: usize,
    strings: Vec<(u32, &'s [u8])>,
}

impl<'s> Pending<'s> {
    /// Nothing pending yet, after a table `committed` bytes long.
    pub fn new(committed: usize) -> Self {
        Self {
            committed,
            end: committed,
            strings: Vec::new(),
        }
    }

    fn bytes<'t>(&'t self, strtab: &'t [u8], offset: usize, len: usize) -> &'t [u8] {
        if offset < self.committed {
            return &strtab[offset..offset + len];
        }
        let index = self
            .strings
            .binary_search_by_key(&(offset as u32), |&(start, _)| start)
            .expect("a pending offset names a pending string");
        self.strings[index].1
    }
}

/// `intern_hashed`, placing a new string after the pending ones instead of
/// copying it now: the same offsets, in the same order.
pub fn intern_deferred<'s>(
    strtab: &[u8],
    names: &mut InternedNames,
    pending: &mut Pending<'s>,
    name: &'s [u8],
    hash: u64,
    record: bool,
) -> Result<u32> {
    if let Some(&packed) = names.primary.get(&hash) {
        let offset = (packed & u64::from(u32::MAX)) as usize;
        let len = (packed >> 32) as usize;
        if pending.bytes(strtab, offset, len) == name {
            return Ok(offset as u32);
        }
        for collision in &names.collisions {
            if collision.hash == hash
                && pending.bytes(strtab, collision.offset as usize, collision.len as usize) == name
            {
                return Ok(collision.offset);
            }
        }
    }
    let offset = u32::try_from(pending.end).context("Mach-O string table exceeds 4 GiB")?;
    let name_len = u32::try_from(name.len()).context("Mach-O symbol name exceeds 4 GiB")?;
    let end = (pending.end)
        .checked_add(name.len() + 1)
        .context("Mach-O string-table size overflows usize")?;
    u32::try_from(end).context("Mach-O string table exceeds 4 GiB")?;
    pending.end = end;
    pending.strings.push((offset, name));
    if !record {
        return Ok(offset);
    }
    let packed = (u64::from(name_len) << 32) | u64::from(offset);
    match names.primary.entry(hash) {
        std::collections::hash_map::Entry::Vacant(slot) => {
            slot.insert(packed);
        }
        std::collections::hash_map::Entry::Occupied(_) => {
            names.collisions.push(NameCollision {
                hash,
                offset,
                len: name_len,
            });
        }
    }
    Ok(offset)
}

/// Copy the pending strings, each NUL-terminated, onto the end of `strtab`
/// on several threads: they are contiguous, and on a debug link they are
/// most of a 76 MB table.
pub fn commit_pending(strtab: &mut Vec<u8>, pending: Pending<'_>) {
    use rayon::prelude::*;
    use std::mem::MaybeUninit;
    let added = pending.end - pending.committed;
    strtab.reserve(added);
    let base = strtab.len();
    let spare = &mut strtab.spare_capacity_mut()[..added];
    let shared = bald_parallel_write::SharedMut::new(spare);
    // Four writers: the table's pages are new, and more threads faulting
    // them in at once contend in the kernel.
    let group = pending.strings.len().div_ceil(4).max(1);
    pending.strings.par_chunks(group).for_each(|chunk| {
        for &(offset, bytes) in chunk {
            let start = offset as usize - base;
            // SAFETY: pending strings tile `base..pending.end` exactly, each
            // with its NUL, and every one belongs to a single chunk.
            unsafe {
                shared.copy_from_nonoverlapping(
                    start,
                    bytes.as_ptr().cast::<MaybeUninit<u8>>(),
                    bytes.len(),
                );
                shared.write(start + bytes.len(), MaybeUninit::new(0));
            }
        }
    });
    // SAFETY: every byte of `base..pending.end` was written above.
    unsafe { strtab.set_len(pending.end) };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn symbol_name_interning_handles_hash_collisions() {
        let mut strtab = vec![0];
        let mut names = InternedNames::default();

        assert_eq!(
            intern_hashed(&mut strtab, &mut names, b"first", 7).unwrap(),
            1
        );
        assert_eq!(
            intern_hashed(&mut strtab, &mut names, b"second", 7).unwrap(),
            7
        );
        assert_eq!(
            intern_hashed(&mut strtab, &mut names, b"first", 7).unwrap(),
            1
        );
        assert_eq!(
            intern_hashed(&mut strtab, &mut names, b"second", 7).unwrap(),
            7
        );
        assert_eq!(strtab, b"\0first\0second\0");
    }
}
