//! The existing output's pages a patch changes, as they were and as they
//! become, read from the file on first touch.

use crate::image::read_exact_at;
use std::borrow::Cow;
use std::collections::BTreeMap;
use std::fs::File;

/// The code-signing page size, which the overlay's pages match.
pub const PAGE: u64 = 1 << bald_macho_types::CS_PAGE_SIZE_LOG2;

pub struct Overlay<'a> {
    file: &'a File,
    /// Writes must stay below this: the old file's link-edit data, which
    /// the patch rebuilds separately.
    limit: u64,
    /// The old file's length: pages past it read as zeros.
    file_len: u64,
    mapped: Option<memmap2::Mmap>,
    pages: BTreeMap<u64, (Vec<u8>, Cow<'a, [u8]>)>,
}

impl<'a> Overlay<'a> {
    pub fn new(file: &'a File, limit: u64) -> Self {
        let file_len = file.metadata().map_or(0, |metadata| metadata.len());
        Self {
            file,
            limit,
            file_len,
            // SAFETY: a read-only view of the validated predecessor inode,
            // retained until this transaction publishes a different inode.
            mapped: (cfg!(target_os = "macos") && file_len >= 1 << 20)
                .then(|| unsafe { memmap2::Mmap::map(file) }.ok())
                .flatten(),
            pages: BTreeMap::new(),
        }
    }

    /// Let writes reach `limit`: the link-edit data, once it is rebuilt.
    pub fn set_limit(&mut self, limit: u64) {
        self.limit = limit;
    }

    fn page(&mut self, index: u64) -> Option<&mut Vec<u8>> {
        if !self.pages.contains_key(&index) {
            let start = index * PAGE;
            let len = (start + PAGE)
                .min(self.limit)
                .checked_sub(start)
                .filter(|&len| len > 0)?;
            let mut bytes = vec![0; len as usize];
            let present = self.file_len.saturating_sub(start).min(len) as usize;
            if let Some(mapped) = &self.mapped {
                if present != 0 {
                    bytes[..present]
                        .copy_from_slice(mapped.get(start as usize..start as usize + present)?);
                }
            } else {
                read_exact_at(self.file, &mut bytes[..present], start).ok()?;
            }
            // A page the old file does not wholly hold is always written,
            // so that the file grows without holes.
            let before = if self.mapped.is_none() && present == bytes.len() {
                bytes.clone()
            } else {
                Vec::new()
            };
            self.pages.insert(index, (before, Cow::Owned(bytes)));
        }
        self.pages
            .get_mut(&index)
            .map(|(_, current)| current.to_mut())
    }

    /// Read the pages that `writes` (file offset, length) touch but do not
    /// cover whole, in parallel, ahead of the writes themselves.
    pub fn preload(&mut self, writes: &[(u64, u64)]) -> Option<()> {
        use rayon::prelude::*;
        let mut wanted = std::collections::BTreeSet::new();
        for &(at, len) in writes {
            let end = at + len;
            for index in [at / PAGE, end.saturating_sub(1) / PAGE] {
                let page_start = index * PAGE;
                let whole = at <= page_start && page_start + PAGE <= end;
                if !whole && !self.pages.contains_key(&index) && (index + 1) * PAGE <= self.limit {
                    wanted.insert(index);
                }
            }
        }
        let (file, file_len, mapped) = (self.file, self.file_len, &self.mapped);
        let loaded: Vec<(u64, Vec<u8>)> = (wanted.into_iter().collect::<Vec<_>>().par_iter())
            .map(|&index| {
                let start = index * PAGE;
                let mut bytes = vec![0; PAGE as usize];
                let present = file_len.saturating_sub(start).min(PAGE) as usize;
                if let Some(mapped) = mapped {
                    if present != 0 {
                        bytes[..present]
                            .copy_from_slice(mapped.get(start as usize..start as usize + present)?);
                    }
                } else {
                    read_exact_at(file, &mut bytes[..present], start).ok()?;
                }
                Some((index, bytes))
            })
            .collect::<Option<_>>()?;
        for (index, bytes) in loaded {
            let start = index * PAGE;
            let before = if mapped.is_none() && file_len >= start + PAGE {
                bytes.clone()
            } else {
                Vec::new()
            };
            self.pages.insert(index, (before, Cow::Owned(bytes)));
        }
        Some(())
    }

    /// Page `index` as the patch leaves it, if it is loaded.
    pub fn page_bytes(&self, index: u64) -> Option<&[u8]> {
        self.pages.get(&index).map(|(_, current)| current.as_ref())
    }

    /// Where writes must stop.
    pub fn limit(&self) -> u64 {
        self.limit
    }

    /// Put `bytes` at file offset `at`.
    pub fn write(&mut self, at: u64, bytes: &[u8]) -> Option<()> {
        self.write_inner(at, bytes, None)
    }

    /// Relocated buffers remain immutable until publication. Borrow whole
    /// pages; a later table or relocation repair copies only its own page.
    pub fn write_borrowed(&mut self, at: u64, bytes: &'a [u8]) -> Option<()> {
        self.write_inner(at, bytes, Some(bytes))
    }

    fn write_inner(&mut self, at: u64, bytes: &[u8], input: Option<&'a [u8]>) -> Option<()> {
        if at.checked_add(bytes.len() as u64)? > self.limit {
            return None;
        }
        let mut done = 0;
        while done < bytes.len() {
            let offset = at + done as u64;
            let within = (offset % PAGE) as usize;
            // A page written whole need not be read first: it counts as
            // changed, as a page past the old end of the file does.
            let index = offset / PAGE;
            if within == 0
                && bytes.len() - done >= PAGE as usize
                && (index + 1) * PAGE <= self.limit
                && !self.pages.contains_key(&index)
            {
                let whole = &bytes[done..done + PAGE as usize];
                // A fresh APFS inode must COW every written block. Link-edit
                // tables often rebuild to identical bytes: compare existing
                // pages on Darwin rather than copying them needlessly.
                let before = if let Some(mapped) = &self.mapped {
                    if mapped.get(offset as usize..offset as usize + PAGE as usize) == Some(whole) {
                        done += PAGE as usize;
                        continue;
                    }
                    Vec::new()
                } else if cfg!(target_os = "macos") && (index + 1) * PAGE <= self.file_len {
                    let mut before = vec![0; PAGE as usize];
                    read_exact_at(self.file, &mut before, index * PAGE).ok()?;
                    if before == whole {
                        done += PAGE as usize;
                        continue;
                    }
                    before
                } else {
                    Vec::new()
                };
                let after = input.map_or_else(
                    || Cow::Owned(whole.to_vec()),
                    |input| Cow::Borrowed(&input[done..done + PAGE as usize]),
                );
                self.pages.insert(index, (before, after));
                done += PAGE as usize;
                continue;
            }
            let page = self.page(offset / PAGE)?;
            let count = (page.len() - within).min(bytes.len() - done);
            page[within..within + count].copy_from_slice(&bytes[done..done + count]);
            done += count;
        }
        Some(())
    }

    /// Zero `len` bytes at file offset `at`.
    pub fn zero(&mut self, at: u64, len: u64) -> Option<()> {
        self.fill(at, len, 0)
    }

    /// Fill a range without allocating a buffer the size of a whole atom.
    pub fn fill(&mut self, at: u64, len: u64, value: u8) -> Option<()> {
        if at.checked_add(len)? > self.limit {
            return None;
        }
        let pattern = vec![value; PAGE as usize];
        let mut done = 0;
        while done < len {
            let count = (PAGE - (at + done) % PAGE).min(len - done);
            self.write(at + done, &pattern[..count as usize])?;
            done += count;
        }
        Some(())
    }

    /// `len` bytes at file offset `at`, as the file holds them before the
    /// patch.
    pub fn read_original(&self, at: u64, len: usize) -> Option<Vec<u8>> {
        let mut bytes = vec![0; len];
        read_exact_at(self.file, &mut bytes, at).ok()?;
        Some(bytes)
    }

    /// `len` bytes at file offset `at`, as the patch leaves them.
    pub fn read(&mut self, at: u64, len: usize) -> Option<Vec<u8>> {
        let mut out = Vec::with_capacity(len);
        while out.len() < len {
            let offset = at + out.len() as u64;
            let within = (offset % PAGE) as usize;
            let page = self.page(offset / PAGE)?;
            let count = (page.len() - within).min(len - out.len());
            out.extend_from_slice(&page[within..within + count]);
        }
        Some(out)
    }

    /// Each changed page, by index, and its new bytes.
    pub fn changed(&self) -> impl Iterator<Item = (u64, &[u8])> {
        (self.pages.iter())
            .filter(|(index, (before, after))| {
                self.mapped
                    .as_ref()
                    .and_then(|mapped| {
                        let at = **index as usize * PAGE as usize;
                        mapped.get(at..at + after.len())
                    })
                    .map_or(before.as_slice() != after.as_ref(), |original| {
                        original != after.as_ref()
                    })
            })
            .map(|(&index, (_, after))| (index, after.as_ref()))
    }
}
