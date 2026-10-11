//! The existing output: where its UUID, symbol table and signature are,
//! and the pages a patch changes, re-signed as a full link signs them.

use std::collections::BTreeMap;
use std::fs::File;
use std::os::unix::fs::FileExt as _;

const PAGE: usize = 1 << bald_macho_types::CS_PAGE_SIZE_LOG2;

/// File writes, by offset.
pub(crate) type Writes = Vec<(usize, Vec<u8>)>;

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
pub(crate) struct Pages<'a> {
    file: &'a File,
    limit: usize,
    pages: BTreeMap<usize, (Vec<u8>, Vec<u8>)>,
}

impl<'a> Pages<'a> {
    pub(crate) fn new(file: &'a File, image: &OutputImage) -> Self {
        Self {
            file,
            limit: image.code_limit,
            pages: BTreeMap::new(),
        }
    }

    fn page(&mut self, index: usize) -> Option<&mut Vec<u8>> {
        if !self.pages.contains_key(&index) {
            let start = index * PAGE;
            let end = (start + PAGE).min(self.limit);
            let mut bytes = vec![0; end.checked_sub(start).filter(|&len| len > 0)?];
            self.file.read_exact_at(&mut bytes, start as u64).ok()?;
            self.pages.insert(index, (bytes.clone(), bytes));
        }
        self.pages.get_mut(&index).map(|(_, current)| current)
    }

    /// Put `bytes` at file offset `at`, which must lie in the signed prefix.
    pub(crate) fn write(&mut self, at: usize, bytes: &[u8]) -> Option<()> {
        if at.checked_add(bytes.len())? > self.limit {
            return None;
        }
        let mut done = 0;
        while done < bytes.len() {
            let offset = at + done;
            let within = offset % PAGE;
            let page = self.page(offset / PAGE)?;
            let count = (page.len() - within).min(bytes.len() - done);
            page[within..within + count].copy_from_slice(&bytes[done..done + count]);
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
    pub(crate) fn sign(mut self, image: &OutputImage) -> Option<(Writes, [u8; 16])> {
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
        let set_uuid = |pages: &mut BTreeMap<usize, (Vec<u8>, Vec<u8>)>, uuid: &[u8; 16]| {
            for (offset, &byte) in (image.uuid_field..).zip(uuid) {
                if let Some((_, page)) = pages.get_mut(&(offset / PAGE)) {
                    page[offset % PAGE] = byte;
                }
            }
        };
        set_uuid(&mut self.pages, &zero);
        let changed: Vec<usize> = (self.pages.iter())
            .filter(|(index, (before, after))| before != after || uuid_pages.contains(index))
            .map(|(&index, _)| index)
            .collect();
        for &index in &changed {
            hashes[index] = bald_sha256::sha256(&self.pages[&index].1);
        }
        let uuid = bald_macho_finish_emit::uuid_from_page_hashes(&hashes);
        set_uuid(&mut self.pages, &uuid);
        let mut writes = Vec::new();
        for index in changed {
            let (before, after) = &self.pages[&index];
            let hash = bald_sha256::sha256(after);
            if before != after {
                writes.push((index * PAGE, after.clone()));
            }
            if hash != original[index] {
                writes.push((image.slots_at + index * 32, hash.to_vec()));
            }
        }
        Some((writes, uuid))
    }
}
