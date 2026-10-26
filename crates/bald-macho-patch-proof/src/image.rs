//! The existing output: where its UUID, symbol table and signature are,
//! and the pages a patch changes, re-signed as a full link signs them.

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::fs::File;
use std::os::unix::fs::FileExt as _;

const PAGE: usize = 1 << bald_macho_types::CS_PAGE_SIZE_LOG2;

/// File writes, by offset.
pub(crate) type Writes<'input> = Vec<(usize, Cow<'input, [u8]>)>;
pub(crate) struct Signed<'input> {
    pub writes: Writes<'input>,
    pub uuid: [u8; 16],
    pub zeros: Vec<(u64, u64)>,
    pub prewritten: Option<(usize, usize)>,
}
type Page<'input> = (Option<Vec<u8>>, Cow<'input, [u8]>);

pub(crate) struct OutputImage {
    /// File offset of the 16 `LC_UUID` bytes.
    pub uuid_field: usize,
    pub uuid: [u8; 16],
    /// (symoff, nsyms, stroff, strsize) of `LC_SYMTAB`.
    pub symtab: (usize, usize, usize, usize),
    /// Where the signed prefix ends: the signature's own offset.
    pub code_limit: usize,
    /// File offset of the CodeDirectory's first page hash.
    pub slots_at: usize,
    pub slots: usize,
}

fn u32_le(bytes: &[u8], at: usize) -> Option<usize> {
    Some(u32::from_le_bytes(bytes.get(at..at + 4)?.try_into().ok()?) as usize)
}

fn u32_be(bytes: &[u8], at: usize) -> Option<usize> {
    Some(u32::from_be_bytes(bytes.get(at..at + 4)?.try_into().ok()?) as usize)
}

impl OutputImage {
    /// Only the ad-hoc signed 64-bit images bald writes.
    pub(crate) fn read(file: &File) -> Option<Self> {
        const LC_SYMTAB: usize = 0x2;
        const LC_UUID: usize = 0x1b;
        const LC_CODE_SIGNATURE: usize = 0x1d;
        let mut head = vec![0; 32];
        file.read_exact_at(&mut head, 0).ok()?;
        if u32_le(&head, 0)? != bald_macho_types::MH_MAGIC_64 as usize {
            return None;
        }
        let commands_size = u32_le(&head, 20)?;
        head.resize(32 + commands_size, 0);
        file.read_exact_at(&mut head[32..], 32).ok()?;
        let (mut uuid_field, mut symtab, mut signature) = (None, None, None);
        let mut at = 32;
        for _ in 0..u32_le(&head, 16)? {
            let (command, size) = (u32_le(&head, at)?, u32_le(&head, at + 4)?);
            match command {
                LC_UUID => uuid_field = Some(at + 8),
                LC_SYMTAB => {
                    symtab = Some((
                        u32_le(&head, at + 8)?,
                        u32_le(&head, at + 12)?,
                        u32_le(&head, at + 16)?,
                        u32_le(&head, at + 20)?,
                    ));
                }
                LC_CODE_SIGNATURE => signature = Some(u32_le(&head, at + 8)?),
                _ => {}
            }
            at = at.checked_add(size).filter(|_| size >= 8)?;
        }
        let uuid_field = uuid_field?;
        let uuid = head.get(uuid_field..uuid_field + 16)?.try_into().ok()?;
        let code_limit = signature?;
        // One SuperBlob holding one CodeDirectory, as bald signs.
        let mut blob = [0u8; 20];
        file.read_exact_at(&mut blob, code_limit as u64).ok()?;
        if u32_be(&blob, 0)? != 0xfade_0cc0 || u32_be(&blob, 12)? != 0 {
            return None;
        }
        let directory = code_limit + u32_be(&blob, 16)?;
        let mut header = [0u8; 40];
        file.read_exact_at(&mut header, directory as u64).ok()?;
        let sha256_pages = header[36] == 32
            && header[37] == 2
            && header[39] as usize == PAGE.trailing_zeros() as usize;
        if u32_be(&header, 0)? != 0xfade_0c02
            || u32_be(&header, 24)? != 0
            || u32_be(&header, 32)? != code_limit
            || !sha256_pages
        {
            return None;
        }
        Some(Self {
            uuid_field,
            uuid,
            symtab: symtab?,
            code_limit,
            slots_at: directory + u32_be(&header, 16)?,
            slots: u32_be(&header, 28)?,
        })
    }
}

/// The signed pages a patch touches, as they were and as they become.
pub(crate) struct Pages<'a, 'input> {
    file: &'a File,
    limit: usize,
    mapped: Option<memmap2::Mmap>,
    borrow_inputs: bool,
    pages: BTreeMap<usize, Page<'input>>,
}

impl<'a, 'input> Pages<'a, 'input> {
    pub(crate) fn new(file: &'a File, image: &OutputImage, borrow_inputs: bool) -> Self {
        Self {
            file,
            limit: image.code_limit,
            borrow_inputs,
            // SAFETY: a read-only view of the validated source inode, held
            // until publication, as for the linker's mapped inputs.
            mapped: (image.code_limit >= 1 << 20)
                .then(|| unsafe { memmap2::Mmap::map(file) }.ok())
                .flatten(),
            pages: BTreeMap::new(),
        }
    }

    fn page(&mut self, index: usize) -> Option<&mut Vec<u8>> {
        if !self.pages.contains_key(&index) {
            let start = index * PAGE;
            let end = (start + PAGE).min(self.limit);
            let mut bytes = vec![0; end.checked_sub(start).filter(|&len| len > 0)?];
            if let Some(mapped) = &self.mapped {
                bytes.copy_from_slice(mapped.get(start..end)?);
            } else {
                self.file.read_exact_at(&mut bytes, start as u64).ok()?;
            }
            let before = self.mapped.is_none().then(|| bytes.clone());
            self.pages.insert(index, (before, Cow::Owned(bytes)));
        }
        self.pages
            .get_mut(&index)
            .map(|(_, current)| current.to_mut())
    }

    fn unchanged(&self, index: usize, page: &Page<'_>) -> bool {
        let (before, after) = page;
        // A borrowed whole page was already compared and found different
        // when inserted. Any later overlay mutation converts it to Owned.
        // Input identities are checked again before borrowed publication.
        if matches!(after, Cow::Borrowed(_)) {
            return false;
        }
        before.as_deref().or_else(|| {
            self.mapped
                .as_ref()?
                .get(index * PAGE..index * PAGE + after.len())
        }) == Some(after.as_ref())
    }

    /// Put `bytes` at file offset `at`, which must lie in the signed prefix.
    pub(crate) fn write(&mut self, at: usize, bytes: &[u8]) -> Option<()> {
        self.write_inner(at, bytes, None)
    }

    /// Whole plain pages can borrow the inspected input until publication.
    /// Partial writes and any later mutation use an owned overlay instead.
    pub(crate) fn write_input(&mut self, at: usize, bytes: &'input [u8]) -> Option<()> {
        self.write_inner(at, bytes, self.borrow_inputs.then_some(bytes))
    }

    fn write_inner(&mut self, at: usize, bytes: &[u8], input: Option<&'input [u8]>) -> Option<()> {
        if at.checked_add(bytes.len())? > self.limit {
            return None;
        }
        let mut done = 0;
        while done < bytes.len() {
            let offset = at + done;
            let within = offset % PAGE;
            let count = (PAGE - within)
                .min(self.limit - offset)
                .min(bytes.len() - done);
            // Do not allocate an overlay for unchanged pages of a large
            // section. Existing overlays still receive writes in order.
            if !self.pages.contains_key(&(offset / PAGE))
                && self.mapped.as_ref().is_some_and(|mapped| {
                    mapped.get(offset..offset + count) == Some(&bytes[done..done + count])
                })
            {
                done += count;
                continue;
            }
            if within == 0
                && count == PAGE
                && self.mapped.is_some()
                && !self.pages.contains_key(&(offset / PAGE))
            {
                let after = input.map_or_else(
                    || Cow::Owned(bytes[done..done + count].to_vec()),
                    |input| Cow::Borrowed(&input[done..done + count]),
                );
                self.pages.insert(offset / PAGE, (None, after));
            } else {
                let page = self.page(offset / PAGE)?;
                page[within..within + count].copy_from_slice(&bytes[done..done + count]);
            }
            done += count;
        }
        Some(())
    }

    /// Read `len` bytes at `at` as the patch leaves them.
    pub(crate) fn read(&mut self, at: usize, len: usize) -> Option<Vec<u8>> {
        let mut out = Vec::with_capacity(len);
        while out.len() < len {
            let offset = at + out.len();
            let within = offset % PAGE;
            let page = self.page(offset / PAGE)?;
            let count = (page.len() - within).min(len - out.len());
            out.extend_from_slice(&page[within..within + count]);
        }
        Some(out)
    }

    /// Derive the new UUID as a full link would, from page hashes taken
    /// with the UUID zero, then re-sign. Returns every file write, page and
    /// hash slot, and the UUID.
    pub(crate) fn sign(
        mut self,
        image: &OutputImage,
        early: Option<&crate::EarlyBody<'_>>,
    ) -> Option<Signed<'input>> {
        let uuid_pages = image.uuid_field / PAGE..=(image.uuid_field + 15) / PAGE;
        for index in uuid_pages.clone() {
            self.page(index)?;
        }
        let mut slots = vec![0u8; image.slots.checked_mul(32)?];
        self.file
            .read_exact_at(&mut slots, image.slots_at as u64)
            .ok()?;
        let original: &[[u8; 32]] = slots.as_chunks::<32>().0;
        let mut hashes = original.to_vec();
        if hashes.len() != image.code_limit.div_ceil(PAGE) {
            return None;
        }
        let zero = [0u8; 16];
        let set_uuid = |pages: &mut BTreeMap<usize, Page<'_>>, uuid: &[u8; 16]| {
            for (offset, &byte) in (image.uuid_field..).zip(uuid) {
                if let Some((_, page)) = pages.get_mut(&(offset / PAGE)) {
                    page.to_mut()[offset % PAGE] = byte;
                }
            }
        };
        set_uuid(&mut self.pages, &zero);
        let changed: Vec<(usize, &[u8])> = (self.pages.iter())
            .filter(|(index, page)| !self.unchanged(**index, page) || uuid_pages.contains(index))
            .map(|(&index, (_, bytes))| (index, bytes.as_ref()))
            .collect();
        let hash_pages = || {
            use rayon::prelude::*;
            changed
                .par_iter()
                .map(|&(index, bytes)| (index, bald_sha256::sha256(bytes)))
                .collect::<Vec<_>>()
        };
        let mut prewritten = None;
        let fresh = if changed.len() * PAGE >= 1 << 20 {
            // Match full-link signing's scoped sidecar: CLI page hashing can
            // use the global executor; embedded calls stay in their own pool.
            bald_execution::threads::scope(|scope| {
                let hashing = scope.spawn(hash_pages);
                if !bald_execution::embedded()
                    && image.code_limit > 2 << 20
                    && image.code_limit <= 32 << 20
                    && changed.iter().map(|(_, b)| b.len()).sum::<usize>() > image.code_limit / 4
                    && let Some(early) = early
                {
                    let untouched_zero =
                        bald_macho_sign::pages::zero_ranges(original, image.code_limit as u64)
                            .into_iter()
                            .flat_map(|(from, to)| (from..to).step_by(PAGE))
                            .filter(|&offset| {
                                changed
                                    .binary_search_by_key(&(offset as usize / PAGE), |&(i, _)| i)
                                    .is_err()
                            })
                            .count()
                            * PAGE;
                    // Keep the verified-zero writer when reserves dominate.
                    if untouched_zero <= 1 << 20 {
                        let body: Vec<_> = changed
                            .iter()
                            .filter(|(i, _)| !uuid_pages.contains(i))
                            .map(|&(i, b)| (i * PAGE, b))
                            .collect();
                        if early(self.file, &body) {
                            prewritten = Some((
                                uuid_pages.start() * PAGE,
                                ((uuid_pages.end() + 1) * PAGE).min(image.code_limit),
                            ));
                        }
                    }
                }
                hashing.join().expect("page hashing panicked")
            })
        } else {
            changed
                .iter()
                .map(|&(index, bytes)| (index, bald_sha256::sha256(bytes)))
                .collect()
        };
        for &(index, hash) in &fresh {
            hashes[index] = hash;
        }
        let uuid = bald_macho_finish_emit::uuid_from_page_hashes(&hashes);
        set_uuid(&mut self.pages, &uuid);
        let mut writes = Vec::new();
        for (index, _) in fresh {
            let page = self.pages.remove(&index)?;
            // Only the UUID pages changed since the hashes above were taken.
            if uuid_pages.contains(&index) {
                hashes[index] = bald_sha256::sha256(&page.1);
            }
            if !self.unchanged(index, &page) {
                writes.push((index * PAGE, page.1));
            }
        }
        // Adjacent slots share one allocation and write. A dense edit can
        // change thousands of hashes; their 32-byte entries are one run.
        let mut start = 0;
        while start < hashes.len() {
            if hashes[start] == original[start] {
                start += 1;
                continue;
            }
            let mut end = start + 1;
            while end < hashes.len() && hashes[end] != original[end] {
                end += 1;
            }
            writes.push((
                image.slots_at + start * 32,
                Cow::Owned(hashes[start..end].as_flattened().to_vec()),
            ));
            start = end;
        }
        let zeros = if cfg!(target_os = "macos") {
            bald_macho_sign::pages::zero_ranges(&hashes, image.code_limit as u64)
        } else {
            Vec::new()
        };
        Some(Signed {
            writes,
            uuid,
            zeros,
            prewritten,
        })
    }
}
