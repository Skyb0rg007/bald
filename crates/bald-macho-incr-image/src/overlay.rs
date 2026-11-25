//! The existing output's pages a patch changes, as they were and as they
//! become, read from the file on first touch.

use crate::image::read_exact_at;
use std::borrow::Cow;
use std::collections::BTreeMap;
use std::fs::File;

/// The code-signing page size, which the overlay's pages match.
pub const PAGE: u64 = 1 << bald_macho_types::CS_PAGE_SIZE_LOG2;

/// A loaded page: the file's bytes when they were read without a map (to
/// tell whether the patch changed them), and the bytes as the patch leaves
/// them. A borrowed page was compared and found changed when inserted.
type Page<'i> = (Option<Vec<u8>>, Cow<'i, [u8]>);

pub struct Overlay<'f, 'i> {
    file: &'f File,
    /// Writes must stay below this: the old file's link-edit data, which
    /// the patch rebuilds separately.
    limit: u64,
    /// The old file's length: pages past it read as zeros.
    file_len: u64,
    mapped: Option<std::sync::Arc<memmap2::Mmap>>,
    /// Read and compare a whole page an unmapped write replaces, rather
    /// than counting it changed unread.
    compare_unmapped: bool,
    pages: BTreeMap<u64, Page<'i>>,
}

impl<'f, 'i> Overlay<'f, 'i> {
    /// The incremental patch's overlay: mapped on Darwin for large outputs,
    /// where whole pages are also compared before a fresh inode copies them.
    pub fn new(file: &'f File, limit: u64) -> Self {
        let file_len = file.metadata().map_or(0, |metadata| metadata.len());
        // SAFETY: a read-only view of the validated predecessor inode,
        // retained until this transaction publishes a different inode.
        let mapped = (cfg!(target_os = "macos") && file_len >= 1 << 20)
            .then(|| unsafe { memmap2::Mmap::map(file) }.ok())
            .flatten();
        Self::with_map(file, limit, mapped, cfg!(target_os = "macos"))
    }

    /// An overlay reading the file through `mapped` where present.
    /// `compare_unmapped` reads each whole page an unmapped write replaces,
    /// so rewriting identical bytes leaves the page unchanged.
    pub fn with_map(file: &'f File, limit: u64, mapped: Option<memmap2::Mmap>, compare_unmapped: bool) -> Self {
        let file_len = mapped
            .as_ref()
            .map_or_else(|| file.metadata().map_or(0, |metadata| metadata.len()), |mapped| mapped.len() as u64);
        Self {
            file,
            limit,
            file_len,
            mapped: mapped.map(std::sync::Arc::new),
            compare_unmapped,
            pages: BTreeMap::new(),
        }
    }

    /// The file under the overlay.
    pub fn file(&self) -> &'f File {
        self.file
    }

    /// Let writes reach `limit`: the link-edit data, once it is rebuilt.
    pub fn set_limit(&mut self, limit: u64) {
        self.limit = limit;
    }

    /// Page `index` as the patch leaves it, read from the file if it is
    /// not loaded yet.
    pub fn page_mut(&mut self, index: u64) -> Option<&mut [u8]> {
        if !self.pages.contains_key(&index) {
            let start = index * PAGE;
            let len = (start + PAGE).min(self.limit).checked_sub(start).filter(|&len| len > 0)?;
            let mut bytes = vec![0; len as usize];
            let present = self.file_len.saturating_sub(start).min(len) as usize;
            if let Some(mapped) = &self.mapped {
                if present != 0 {
                    bytes[..present].copy_from_slice(mapped.get(start as usize..start as usize + present)?);
                }
            } else {
                read_exact_at(self.file, &mut bytes[..present], start).ok()?;
            }
            // A page the old file does not wholly hold is always written,
            // so that the file grows without holes.
            let before = (self.mapped.is_none() && present == bytes.len()).then(|| bytes.clone());
            self.pages.insert(index, (before, Cow::Owned(bytes)));
        }
        self.pages.get_mut(&index).map(|(_, current)| current.to_mut().as_mut_slice())
    }

    /// Page `index` as the patch leaves it, if it is loaded.
    pub fn loaded_mut(&mut self, index: u64) -> Option<&mut [u8]> {
        self.pages.get_mut(&index).map(|(_, current)| current.to_mut().as_mut_slice())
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
                        bytes[..present].copy_from_slice(mapped.get(start as usize..start as usize + present)?);
                    }
                } else {
                    read_exact_at(file, &mut bytes[..present], start).ok()?;
                }
                Some((index, bytes))
            })
            .collect::<Option<_>>()?;
        for (index, bytes) in loaded {
            let start = index * PAGE;
            let before = (mapped.is_none() && file_len >= start + PAGE).then(|| bytes.clone());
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
    pub fn write_borrowed(&mut self, at: u64, bytes: &'i [u8]) -> Option<()> {
        self.write_inner(at, bytes, Some(bytes))
    }

    fn write_inner(&mut self, at: u64, bytes: &[u8], input: Option<&'i [u8]>) -> Option<()> {
        if at.checked_add(bytes.len() as u64)? > self.limit {
            return None;
        }
        let mut done = 0;
        while done < bytes.len() {
            let offset = at + done as u64;
            let within = (offset % PAGE) as usize;
            let index = offset / PAGE;
            let count = (PAGE as usize - within).min((self.limit - offset) as usize).min(bytes.len() - done);
            // Do not allocate an overlay for unchanged pages of a large
            // section. Existing overlays still receive writes in order.
            if self.mapped.as_ref().is_some_and(|mapped| {
                !self.pages.contains_key(&index)
                    && mapped.get(offset as usize..offset as usize + count) == Some(&bytes[done..done + count])
            }) {
                done += count;
                continue;
            }
            // A page written whole need not be read first: it counts as
            // changed, as a page past the old end of the file does.
            if within == 0 && count == PAGE as usize && !self.pages.contains_key(&index) {
                let whole = &bytes[done..done + count];
                // A fresh APFS inode must COW every written block. Link-edit
                // tables often rebuild to identical bytes: compare existing
                // pages rather than copying them needlessly. A mapped page
                // was compared above.
                let before = if self.mapped.is_none() && self.compare_unmapped && (index + 1) * PAGE <= self.file_len {
                    let mut before = vec![0; PAGE as usize];
                    read_exact_at(self.file, &mut before, index * PAGE).ok()?;
                    if before == whole {
                        done += count;
                        continue;
                    }
                    Some(before)
                } else {
                    None
                };
                let after =
                    input.map_or_else(|| Cow::Owned(whole.to_vec()), |input| Cow::Borrowed(&input[done..done + count]));
                self.pages.insert(index, (before, after));
                done += count;
                continue;
            }
            let page = self.page_mut(index)?;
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
            let page = self.page_mut(offset / PAGE)?;
            let count = (page.len() - within).min(len - out.len());
            out.extend_from_slice(&page[within..within + count]);
        }
        Some(out)
    }

    /// The old file's map, which outlives borrows of the overlay: `None`
    /// unmapped.
    pub fn map(&self) -> Option<std::sync::Arc<memmap2::Mmap>> {
        self.mapped.clone()
    }

    /// Whether the patch has loaded no page of the `len` bytes at `at`,
    /// which the old file's map then holds as the patch leaves them.
    pub fn untouched(&self, at: u64, len: usize) -> bool {
        let end = (at + len as u64).div_ceil(PAGE);
        at + len as u64 <= self.file_len && self.pages.range(at / PAGE..end).next().is_none()
    }

    /// `len` bytes at `at`, as `read` returns them, without loading pages:
    /// a scan of many places a patch mostly leaves alone keeps the overlay
    /// (and what signing and publication visit) to the pages it writes.
    pub fn peek(&self, at: u64, len: usize) -> Option<Vec<u8>> {
        let mut out = Vec::with_capacity(len);
        while out.len() < len {
            let offset = at + out.len() as u64;
            let (index, within) = (offset / PAGE, (offset % PAGE) as usize);
            let page_len = (index * PAGE + PAGE).min(self.limit).saturating_sub(index * PAGE) as usize;
            let count = page_len.checked_sub(within).filter(|&count| count > 0)?.min(len - out.len());
            if let Some((_, page)) = self.pages.get(&index) {
                out.extend_from_slice(&page[within..within + count]);
                continue;
            }
            let (start, present) = (out.len(), self.file_len.saturating_sub(offset).min(count as u64) as usize);
            out.resize(start + count, 0);
            match &self.mapped {
                Some(mapped) => {
                    out[start..start + present].copy_from_slice(mapped.get(offset as usize..offset as usize + present)?)
                }
                None => read_exact_at(self.file, &mut out[start..start + present], offset).ok()?,
            }
        }
        Some(out)
    }

    fn is_changed(&self, index: u64, (before, after): &Page<'_>) -> bool {
        if matches!(after, Cow::Borrowed(_)) {
            return true;
        }
        let at = index as usize * PAGE as usize;
        before.as_deref().or_else(|| self.mapped.as_ref()?.get(at..at + after.len())) != Some(after.as_ref())
    }

    /// Each loaded page, by index, its bytes, and whether the patch changed
    /// them.
    pub fn loaded(&self) -> impl Iterator<Item = (u64, &[u8], bool)> {
        (self.pages.iter()).map(|(&index, page)| (index, page.1.as_ref(), self.is_changed(index, page)))
    }

    /// Each changed page, by index, and its new bytes.
    pub fn changed(&self) -> impl Iterator<Item = (u64, &[u8])> {
        self.loaded().filter(|&(_, _, changed)| changed).map(|(index, bytes, _)| (index, bytes))
    }

    /// Remove loaded page `index`: its bytes, and whether the patch changed
    /// them.
    pub fn take(&mut self, index: u64) -> Option<(Cow<'i, [u8]>, bool)> {
        let page = self.pages.remove(&index)?;
        let changed = self.is_changed(index, &page);
        Some((page.1, changed))
    }
}

#[cfg(test)]
mod tests {
    use super::{Overlay, PAGE};
    use std::io::Write as _;

    #[test]
    fn untouched_ranges_are_those_with_no_loaded_page_within_the_file() {
        let mut file = tempfile::tempfile().unwrap();
        file.write_all(&vec![7; 4 * PAGE as usize]).unwrap();
        let mut overlay = Overlay::with_map(&file, 4 * PAGE, None, false);
        overlay.write(PAGE + 5, b"x").unwrap();
        assert!(overlay.untouched(0, PAGE as usize));
        assert!(!overlay.untouched(PAGE - 1, 2));
        assert!(!overlay.untouched(PAGE + 100, 10));
        assert!(overlay.untouched(2 * PAGE, 2 * PAGE as usize));
        assert!(!overlay.untouched(3 * PAGE, PAGE as usize + 1), "past the file's end");
    }

    /// A peek sees the patch's writes and the file's bytes, through a map
    /// or not, yet loads no page: only written pages are signed and published.
    #[test]
    fn peeks_read_as_the_patch_leaves_bytes_without_loading_pages() {
        let mut file = tempfile::tempfile().unwrap();
        let bytes: Vec<u8> = (0..3 * PAGE + 100).map(|at| (at % 251) as u8).collect();
        file.write_all(&bytes).unwrap();
        let map = Some(unsafe { memmap2::Mmap::map(&file) }.unwrap());
        for mapped in [None, map] {
            let mut overlay = Overlay::with_map(&file, 4 * PAGE, mapped, false);
            overlay.write(PAGE - 2, b"abcd").unwrap();
            let (at, len) = (PAGE - 10, 2 * PAGE as usize + 300);
            let peeked = overlay.peek(at, len).unwrap();
            // Only the two pages the write straddles.
            assert_eq!(overlay.loaded().count(), 2);
            assert_eq!(peeked, overlay.read(at, len).unwrap());
            assert_eq!(&peeked[8..12], b"abcd");
            assert_eq!(peeked[20], bytes[(at + 20) as usize]);
            // Past the file's end, below the limit, pages read as zeros.
            assert!(peeked[(3 * PAGE + 100 - at) as usize..].iter().all(|&byte| byte == 0));
            assert_eq!(overlay.peek(4 * PAGE - 1, 2), None);
        }
    }
}
