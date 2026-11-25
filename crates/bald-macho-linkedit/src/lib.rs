//! Mach-O link-edit data: where each piece goes, and putting it there,
//! either in memory after the image or straight into the output file.

use anyhow::{Context, Result};
use bald_error::implementation::{integer_context as int_context, integer_context_message as int_context_message};
use std::path::Path;

pub struct LinkeditLayout {
    pub rebase: u32,
    pub bind: u32,
    pub weak_bind: u32,
    pub chained: u32,
    pub export: u32,
    pub function_starts: u32,
    pub data_in_code: u32,
    pub symtab: u32,
    pub indirect: u32,
    pub strtab: u32,
    /// Encoded string-table and function-start sizes.
    pub strtab_size: u32,
    pub function_starts_size: u32,
    pub code_signature: u32,
    pub code_signature_size: u32,
    pub linkedit_size: u64,
    pub file_end: u64,
    pub signature_identifier: String,
}

/// The room an incremental image keeps for a link-edit stream of `len`
/// bytes that had `old`: as much while it fits, else an eighth more, so
/// that a patch's few bytes more or less of fixups, exports or function
/// starts do not move all the link-edit data after them.
pub fn incremental_room(len: usize, old: usize) -> usize {
    match len {
        0 => 0,
        _ if len <= old => old,
        _ => (len + len / 8 + 64) / 8 * 8,
    }
}

/// The room an incremental image keeps before its string table for
/// symbols a patch adds: a sixty-fourth of `symtab_len` and a page more.
pub fn incremental_strings_room(symtab_len: usize) -> u32 {
    u32::try_from(symtab_len / 64 + 4096).unwrap_or(u32::MAX) / 8 * 8
}

/// `bytes`, which end at a zero (or are read whole), in `len` bytes.
pub fn pad_with_zeros(mut bytes: Vec<u8>, len: usize) -> Vec<u8> {
    bytes.resize(len.max(bytes.len()), 0);
    bytes
}

/// Rebase opcodes in `len` bytes. dyld refuses opcodes done well before
/// their end, so the room repeats a type opcode, which rebases nothing,
/// before the one DONE. A stream's last opcode is never zero but for DONE.
pub fn pad_rebase(mut bytes: Vec<u8>, len: usize) -> Vec<u8> {
    use bald_macho_types::{REBASE_OPCODE_DONE, REBASE_OPCODE_SET_TYPE_IMM, REBASE_TYPE_POINTER};
    if bytes.is_empty() {
        return bytes;
    }
    let len = len.max(bytes.len());
    bytes.truncate(bytes.iter().rposition(|&byte| byte != 0).map_or(0, |last| last + 1));
    bytes.resize(len - 1, REBASE_OPCODE_SET_TYPE_IMM | REBASE_TYPE_POINTER);
    bytes.push(REBASE_OPCODE_DONE);
    bytes
}

pub struct LinkeditPayload<'a> {
    pub rebase: &'a [u8],
    pub bind: &'a [u8],
    pub weak_bind: &'a [u8],
    pub chained: &'a [u8],
    pub export: &'a [u8],
    pub function_starts: &'a [u8],
    pub data_in_code: &'a [u8],
    pub symtab: &'a [u8],
    pub indirect: &'a [u8],
    pub strtab: &'a [u8],
}

impl LinkeditLayout {
    /// Standard dyld order: fixups, exports, function starts, data-in-code,
    /// symbols, indirect symbols, strings and an optional signature.
    pub fn new(fileoff: u64, payload: &LinkeditPayload<'_>, output: &Path, signed: bool) -> Result<Self> {
        Self::with_strings_at(fileoff, payload, output, signed, 0)
    }

    /// As `new`, with the string table at `strings_at` or later: zeros fill
    /// the room before it, which an incremental image keeps so that a patch
    /// adding symbols does not move every string.
    pub fn with_strings_at(
        fileoff: u64,
        payload: &LinkeditPayload<'_>,
        output: &Path,
        signed: bool,
        strings_at: u32,
    ) -> Result<Self> {
        Self::with_strings(fileoff, payload, output, signed, (strings_at, payload.strtab.len()))
    }

    /// As `with_strings_at`, for a string table of `len` bytes, which the
    /// caller writes (`payload.strtab` is ignored).
    pub fn with_strings(
        fileoff: u64,
        payload: &LinkeditPayload<'_>,
        output: &Path,
        signed: bool,
        (strings_at, len): (u32, usize),
    ) -> Result<Self> {
        let size = |bytes: &[u8], name: &str| -> Result<u32> {
            u32::try_from(bytes.len()).map_err(|conversion_error| {
                int_context_message(conversion_error, format!("Mach-O {name} payload exceeds 4 GiB"))
            })
        };
        // `offset` past `len` bytes, 8-aligned when `align`.
        // `offset` past `len` bytes of the `name` piece, 8-aligned when
        // `align`.
        let after = |offset: u32, len: u32, align: bool, name: &str| -> Result<u32> {
            let end = offset.checked_add(len).with_context(|| format!("Mach-O {name} offset exceeds u32"))?;
            if align {
                end.checked_next_multiple_of(8).with_context(|| format!("Mach-O {name} offset exceeds u32"))
            } else {
                Ok(end)
            }
        };
        let start = u32::try_from(fileoff).map_err(|e| int_context(e, "Mach-O __LINKEDIT offset exceeds u32"))?;
        let p = payload;
        let strtab_size =
            u32::try_from(len).map_err(|e| int_context(e, "Mach-O string-table payload exceeds 4 GiB"))?;
        let function_starts_size = size(p.function_starts, "function-starts")?;
        // (rebase, bind, weak bind, chained, export, function starts, data in
        // code, symbol table, indirect, string table, end)
        let offsets: [u32; 11] = {
            let bind = after(start, size(p.rebase, "rebase")?, false, "rebase")?;
            let weak_bind = after(bind, size(p.bind, "bind")?, false, "bind")?;
            let chained = after(weak_bind, size(p.weak_bind, "weak-bind")?, false, "weak-bind")?;
            let export = after(chained, size(p.chained, "chained-fixup")?, false, "chained-fixup")?;
            let function_starts = after(export, size(p.export, "export")?, false, "export")?;
            let data_in_code = after(function_starts, function_starts_size, false, "function-starts")?;
            let symtab = after(data_in_code, size(p.data_in_code, "data-in-code")?, false, "data-in-code")?;
            let indirect = after(symtab, size(p.symtab, "symbol-table")?, false, "symbol-table")?;
            let strtab =
                after(indirect, size(p.indirect, "indirect-symbol")?, false, "indirect-symbol")?.max(strings_at);
            let end = after(strtab, strtab_size, false, "string-table")?;
            [start, bind, weak_bind, chained, export, function_starts, data_in_code, symtab, indirect, strtab, end]
        };
        let [
            rebase_offset,
            bind_offset,
            weak_bind_offset,
            chained_offset,
            export_offset,
            function_starts_offset,
            data_in_code_offset,
            symtab_offset,
            indirect_offset,
            strtab_offset,
            string_end,
        ] = offsets;
        let signature_identifier = output.file_name().and_then(|name| name.to_str()).unwrap_or("a.out").to_string();
        let (code_signature, code_signature_size) = if signed {
            let code_signature = string_end
                .checked_add(15)
                .map(|offset| offset & !15)
                .context("Mach-O code-signature offset exceeds u32")?;
            let slots = bald_macho_sign::n_code_slots(u64::from(code_signature))?;
            let size = bald_macho_sign::signature_size(&signature_identifier, slots)?;
            (code_signature, u32::try_from(size).map_err(|e| int_context(e, "Mach-O code signature exceeds 4 GiB"))?)
        } else {
            (string_end, 0)
        };
        let file_end = u64::from(code_signature)
            .checked_add(u64::from(code_signature_size))
            .context("Mach-O file size overflows u64")?;
        Ok(Self {
            rebase: rebase_offset,
            bind: bind_offset,
            weak_bind: weak_bind_offset,
            chained: chained_offset,
            export: export_offset,
            function_starts: function_starts_offset,
            data_in_code: data_in_code_offset,
            symtab: symtab_offset,
            indirect: indirect_offset,
            strtab: strtab_offset,
            strtab_size,
            function_starts_size,
            code_signature,
            code_signature_size,
            linkedit_size: file_end.checked_sub(fileoff).context("Mach-O __LINKEDIT end precedes its start")?,
            file_end,
            signature_identifier,
        })
    }

    /// Each piece of `payload` at its file offset, in file order.
    pub fn pieces<'a>(&self, payload: &LinkeditPayload<'a>) -> [(usize, &'a [u8]); 10] {
        [
            (self.rebase as usize, payload.rebase),
            (self.bind as usize, payload.bind),
            (self.weak_bind as usize, payload.weak_bind),
            (self.chained as usize, payload.chained),
            (self.export as usize, payload.export),
            (self.function_starts as usize, payload.function_starts),
            (self.data_in_code as usize, payload.data_in_code),
            (self.symtab as usize, payload.symtab),
            (self.indirect as usize, payload.indirect),
            (self.strtab as usize, payload.strtab),
        ]
    }

    /// Append the payload to `image`, which holds the file from `base`, where
    /// the link-edit data starts, zeroing only the padding between pieces and
    /// the signature space.
    pub fn append(
        &self,
        image: &mut Vec<u8>,
        base: usize,
        payload: &LinkeditPayload<'_>,
        file_end: usize,
    ) -> Result<()> {
        let file_end = file_end.checked_sub(base).context("Mach-O link-edit data precedes the image")?;
        let mut pieces = self.pieces(payload);
        pieces.sort_by_key(|&(offset, _)| offset);
        image.reserve(file_end.saturating_sub(image.len()));
        if append_parallel(image, base, &pieces, file_end)? {
            return Ok(());
        }
        for (offset, bytes) in pieces {
            let start = offset.checked_sub(base).context("Mach-O link-edit piece precedes the link-edit data")?;
            let end = start.checked_add(bytes.len()).context("Mach-O linkedit range overflows usize")?;
            if start < image.len() {
                if end > image.len() {
                    image.resize(end, 0);
                }
                image[start..end].copy_from_slice(bytes);
            } else {
                image.resize(start, 0);
                image.extend_from_slice(bytes);
            }
        }
        anyhow::ensure!(image.len() <= file_end, "Mach-O linkedit payload exceeds the image");
        image.resize(file_end, 0);
        Ok(())
    }

    #[cfg(test)]
    fn write(&self, output: &mut [u8], payload: &LinkeditPayload<'_>) -> Result<()> {
        for (start, bytes) in self.pieces(payload) {
            let end = start.checked_add(bytes.len()).context("Mach-O linkedit range overflows usize")?;
            output.get_mut(start..end).context("Mach-O linkedit payload exceeds the image")?.copy_from_slice(bytes);
        }
        Ok(())
    }
}

/// `LinkeditLayout::append` on several threads, when the pieces follow the
/// image and one another: the link-edit data is new memory, and first
/// touching 120 MB of it from one thread took 8 ms of a debug link. Returns
/// false, having written nothing, when the layout is not that simple.
fn append_parallel(image: &mut Vec<u8>, file_base: usize, pieces: &[(usize, &[u8])], file_end: usize) -> Result<bool> {
    use rayon::prelude::*;
    use std::mem::MaybeUninit;
    const CHUNK: usize = 1 << 20;
    let base = image.len();
    // (destination offset from `base`, source bytes or zeros, length)
    let mut jobs: Vec<(usize, Option<&[u8]>, usize)> = Vec::new();
    let mut at = base;
    for &(offset, bytes) in pieces {
        if bytes.is_empty() {
            continue;
        }
        let Some(start) = offset.checked_sub(file_base) else {
            return Ok(false);
        };
        if start < at {
            return Ok(false);
        }
        if start > at {
            jobs.push((at - base, None, start - at));
        }
        for (index, chunk) in bytes.chunks(CHUNK).enumerate() {
            jobs.push((start - base + index * CHUNK, Some(chunk), chunk.len()));
        }
        at = start + bytes.len();
    }
    if at > file_end {
        return Ok(false);
    }
    if file_end > at {
        jobs.push((at - base, None, file_end - at));
    }
    let length = file_end - base;
    let spare = image.spare_capacity_mut().get_mut(..length).context("Mach-O image reservation is too small")?;
    let shared = bald_parallel_write::SharedMut::new(spare);
    // Four writers: more faulting in these new pages contend in the kernel.
    let group = jobs.len().div_ceil(4).max(1);
    jobs.par_chunks(group).flat_map_iter(|jobs| jobs.iter()).for_each(|&(start, source, len)| {
        // SAFETY: the jobs tile `0..length` of the reserved spare capacity
        // exactly: pieces are sorted, do not overlap (checked above), and
        // gaps and the tail are zero-filled, so each byte is written once.
        match source {
            // SAFETY: as above; `bytes` is `len` long and outside `image`.
            Some(bytes) => unsafe {
                shared.copy_from_nonoverlapping(start, bytes.as_ptr().cast::<MaybeUninit<u8>>(), len)
            },
            None => unsafe { shared.range(start..start + len) }.fill(MaybeUninit::new(0)),
        }
    });
    // SAFETY: every byte up to `file_end` was initialized above.
    unsafe { image.set_len(file_end) };
    Ok(true)
}

/// `range` of a file made of `pieces`, each `(file offset, bytes)`, sorted
/// and disjoint, with zeros between them.
pub fn gather(pieces: &[(usize, &[u8])], range: std::ops::Range<usize>) -> Vec<u8> {
    let mut bytes = vec![0; range.len()];
    for &(offset, piece) in pieces {
        let start = offset.max(range.start);
        let end = (offset + piece.len()).min(range.end);
        if start < end {
            bytes[start - range.start..end - range.start].copy_from_slice(&piece[start - offset..end - offset]);
        }
    }
    bytes
}

/// The code-signing page hashes of `range` of the file `gather` describes;
/// `range` starts on a page, and its last page may be short.
#[cfg(any(unix, test))]
fn page_hashes(pieces: &[(usize, &[u8])], range: std::ops::Range<usize>) -> Vec<[u8; 32]> {
    use rayon::prelude::*;
    let page = 1usize << bald_macho_types::CS_PAGE_SIZE_LOG2;
    let pages = range.len().div_ceil(page);
    (0..pages)
        .into_par_iter()
        .with_min_len(16)
        .map(|index| {
            let start = range.start + index * page;
            let end = (start + page).min(range.end);
            // A page inside one piece is hashed in place.
            let within = pieces.partition_point(|&(offset, _)| offset <= start);
            match within.checked_sub(1).map(|at| pieces[at]) {
                Some((offset, piece)) if end <= offset + piece.len() => {
                    bald_macho_sign::code_page_hash(&piece[start - offset..end - offset])
                }
                _ => bald_macho_sign::code_page_hash(&gather(pieces, start..end)),
            }
        })
        .collect()
}

/// The stretches of a fresh output file that alignment padding leaves zero
/// (between `contents`, its `(offset, size)` byte ranges, and up to `end`):
/// at least 1 MiB, in whole 64 KiB blocks. Left unwritten, they read as
/// zeros without taking disk blocks, as in ld64.lld's mapped output.
pub fn padding_holes(mut contents: Vec<(u64, u64)>, end: u64) -> Vec<std::ops::Range<u64>> {
    const BLOCK: u64 = 1 << 16;
    contents.retain(|&(_, size)| size != 0);
    contents.sort_unstable();
    let mut holes = Vec::new();
    let mut at = 0u64;
    for (offset, size) in contents.into_iter().chain([(end, 0)]) {
        let (start, stop) = (at.next_multiple_of(BLOCK), offset / BLOCK * BLOCK);
        if stop >= start + (1 << 20) {
            holes.push(start..stop);
        }
        at = at.max(offset + size);
    }
    holes
}

/// Write `bytes` to `file` at `offset`, skipping what lies in `holes`
/// (sorted file ranges, zero in `bytes`): `file` was created empty, and a
/// later write past each hole makes it read as zeros.
#[cfg(unix)]
pub fn write_around_holes(
    file: &std::fs::File,
    bytes: &[u8],
    offset: u64,
    holes: &[std::ops::Range<u64>],
) -> std::io::Result<()> {
    use std::os::unix::fs::FileExt as _;
    let end = offset + bytes.len() as u64;
    let mut at = offset;
    for hole in holes {
        let (start, stop) = (hole.start.max(at), hole.end.min(end));
        if start < stop {
            file.write_all_at(&bytes[(at - offset) as usize..(start - offset) as usize], at)?;
            at = stop;
        }
    }
    file.write_all_at(&bytes[(at - offset) as usize..], at)
}

/// Write `write` of the file `gather` describes to `file`, gaps included,
/// while taking the `page_hashes` of `hash`.
#[cfg(unix)]
pub fn write_and_hash(
    file: &std::fs::File,
    pieces: &[(usize, &[u8])],
    write: std::ops::Range<usize>,
    hash: std::ops::Range<usize>,
) -> std::io::Result<Vec<[u8; 32]>> {
    use std::os::unix::fs::FileExt as _;
    let (written, hashes) = rayon::join(
        || -> std::io::Result<()> {
            let mut at = write.start;
            for &(offset, piece) in pieces {
                let start = offset.max(write.start);
                let end = (offset + piece.len()).min(write.end);
                if start >= end {
                    continue;
                }
                if at < start {
                    file.write_all_at(&gather(&[], at..start), at as u64)?;
                }
                file.write_all_at(&piece[start - offset..end - offset], start as u64)?;
                at = end;
            }
            if at < write.end {
                file.write_all_at(&gather(&[], at..write.end), at as u64)?;
            }
            Ok(())
        },
        || page_hashes(pieces, hash),
    );
    written.map(|()| hashes)
}

#[cfg(not(unix))]
pub fn write_and_hash(
    _: &std::fs::File,
    _: &[(usize, &[u8])],
    _: std::ops::Range<usize>,
    _: std::ops::Range<usize>,
) -> std::io::Result<Vec<[u8; 32]>> {
    Err(std::io::Error::other("early output needs unix"))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A patch's streams keep their room while they fit, and a rebase
    /// stream's room rebases nothing: DONE is its last byte, as dyld wants.
    #[test]
    fn incremental_room_keeps_streams_in_place_and_rebase_done_last() {
        use super::{incremental_room, pad_rebase, pad_with_zeros};
        assert_eq!(incremental_room(0, 64), 0);
        assert_eq!(incremental_room(40, 64), 64);
        assert_eq!(incremental_room(80, 64), (80 + 10 + 64) / 8 * 8);
        // DO_REBASE_IMM_TIMES 3, DONE, alignment.
        let rebase = vec![0x53, 0x00, 0, 0, 0, 0, 0, 0];
        let padded = pad_rebase(rebase, 24);
        assert_eq!(padded.len(), 24);
        assert_eq!(padded[0], 0x53);
        assert!(padded[1..23].iter().all(|&byte| byte == 0x11));
        assert_eq!(padded[23], 0x00);
        assert!(pad_rebase(Vec::new(), 24).is_empty());
        assert_eq!(pad_with_zeros(vec![1, 2], 8), [1, 2, 0, 0, 0, 0, 0, 0]);
    }

    #[test]
    fn padding_holes_are_whole_blocks_of_large_gaps() {
        let mib = 1 << 20;
        // Header, a section at 3 MiB + 5, a small gap, then the end.
        let contents = vec![(3 * mib + 5, 10), (0, 0x4000), (3 * mib + 0x8000, 4)];
        assert_eq!(
            padding_holes(contents.clone(), 3 * mib + 0x9000),
            [std::ops::Range { start: 0x10000, end: 3 * mib }]
        );
        assert_eq!(padding_holes(contents, 5 * mib), [0x10000..3 * mib, 3 * mib + 0x10000..5 * mib]);
        assert!(padding_holes(vec![(0, 0x4000), (mib, 1)], 2 * mib).is_empty());
    }

    fn payload<'a>(bytes: &'a [u8]) -> LinkeditPayload<'a> {
        LinkeditPayload {
            rebase: bytes,
            bind: &[],
            weak_bind: &[],
            chained: &[],
            export: &[],
            function_starts: &[],
            data_in_code: &[],
            symtab: &[],
            indirect: &[],
            strtab: &[],
        }
    }

    /// Pages straddling pieces and gaps hash as the gathered bytes do.
    #[test]
    fn page_hashes_match_the_gathered_file() {
        let page = 1usize << bald_macho_types::CS_PAGE_SIZE_LOG2;
        let a: Vec<u8> = (0..page + 100).map(|i| i as u8).collect();
        let b: Vec<u8> = (0..3 * page).map(|i| (i * 7) as u8).collect();
        let pieces = [(page, &a[..]), (2 * page + 116, &b[..])];
        let end = 2 * page + 116 + b.len() + 9;
        let file = gather(&pieces, page..end);
        let expected: Vec<[u8; 32]> = file.chunks(page).map(bald_sha256::sha256).collect();
        assert_eq!(page_hashes(&pieces, page..end), expected);
    }

    #[test]
    fn linkedit_layout_rejects_unencodable_offsets() {
        let error = LinkeditLayout::new(u64::from(u32::MAX) + 1, &payload(&[]), Path::new("a.out"), true)
            .err()
            .expect("oversized __LINKEDIT offset should fail");
        assert!(error.to_string().contains("offset exceeds u32"), "{error}");

        let error = LinkeditLayout::new(u64::from(u32::MAX), &payload(&[0]), Path::new("a.out"), true)
            .err()
            .expect("overflowing __LINKEDIT payload should fail");
        assert!(error.to_string().contains("rebase offset exceeds u32"), "{error}");
    }

    #[test]
    fn linkedit_writer_checks_the_output_range() {
        let data = [1, 2, 3, 4];
        let layout = LinkeditLayout::new(0, &payload(&data), Path::new("a.out"), true).unwrap();
        let error = layout.write(&mut [0; 2], &payload(&data)).unwrap_err();
        assert!(error.to_string().contains("exceeds the image"), "{error}");
    }
}
