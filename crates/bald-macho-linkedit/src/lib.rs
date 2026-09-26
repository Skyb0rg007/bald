//! Mach-O link-edit data: where each piece goes, and putting it there,
//! either in memory after the image or straight into the output file.

use anyhow::{Context, Result};
use std::path::Path;

pub struct LinkeditLayout {
    pub rebase: u32,
    pub bind: u32,
    pub chained: u32,
    pub export: u32,
    pub function_starts: u32,
    pub data_in_code: u32,
    pub symtab: u32,
    pub indirect: u32,
    pub strtab: u32,
    pub code_signature: u32,
    pub code_signature_size: u32,
    pub linkedit_size: u64,
    pub file_end: u64,
    pub signature_identifier: String,
}

pub struct LinkeditPayload<'a> {
    pub rebase: &'a [u8],
    pub bind: &'a [u8],
    pub chained: &'a [u8],
    pub export: &'a [u8],
    pub function_starts: &'a [u8],
    pub data_in_code: &'a [u8],
    pub symtab: &'a [u8],
    pub indirect: &'a [u8],
    pub strtab: &'a [u8],
}

impl LinkeditLayout {
    /// Unless `signed`, the file ends with the string table, as Apple
    /// `ld -no_adhoc_codesign` ends it, and the signature is empty.
    pub fn new(
        fileoff: u64,
        payload: &LinkeditPayload<'_>,
        output: &Path,
        signed: bool,
    ) -> Result<Self> {
        let LinkeditPayload {
            rebase,
            bind,
            chained,
            export,
            function_starts,
            data_in_code,
            symtab,
            indirect,
            strtab,
        } = payload;
        let add_payload = |offset: u32, bytes: &[u8], name: &str| -> Result<u32> {
            offset
                .checked_add(
                    u32::try_from(bytes.len())
                        .with_context(|| format!("Mach-O {name} payload exceeds 4 GiB"))?,
                )
                .with_context(|| format!("Mach-O {name} offset exceeds u32"))
        };
        let rebase_offset =
            u32::try_from(fileoff).context("Mach-O __LINKEDIT offset exceeds u32")?;
        let bind_offset = add_payload(rebase_offset, rebase, "rebase")?;
        let chained_offset = add_payload(bind_offset, bind, "bind")?;
        let export_offset = add_payload(chained_offset, chained, "chained-fixup")?;
        let function_starts_offset = add_payload(export_offset, export, "export")?;
        let data_in_code_offset =
            add_payload(function_starts_offset, function_starts, "function-starts")?;
        let symtab_offset = add_payload(data_in_code_offset, data_in_code, "data-in-code")?;
        let indirect_offset = add_payload(symtab_offset, symtab, "symbol-table")?;
        let strtab_offset = add_payload(indirect_offset, indirect, "indirect-symbol")?;
        let signature_identifier = output
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("a.out")
            .to_string();
        let string_end = add_payload(strtab_offset, strtab, "string-table")?;
        let (code_signature, code_signature_size) = if signed {
            let code_signature = string_end
                .checked_add(15)
                .map(|offset| offset & !15)
                .context("Mach-O code-signature offset exceeds u32")?;
            let slots = bald_macho_sign::n_code_slots(u64::from(code_signature))?;
            let size = bald_macho_sign::signature_size(&signature_identifier, slots)?;
            (
                code_signature,
                u32::try_from(size).context("Mach-O code signature exceeds 4 GiB")?,
            )
        } else {
            (string_end, 0)
        };
        let file_end = u64::from(code_signature)
            .checked_add(u64::from(code_signature_size))
            .context("Mach-O file size overflows u64")?;
        Ok(Self {
            rebase: rebase_offset,
            bind: bind_offset,
            chained: chained_offset,
            export: export_offset,
            function_starts: function_starts_offset,
            data_in_code: data_in_code_offset,
            symtab: symtab_offset,
            indirect: indirect_offset,
            strtab: strtab_offset,
            code_signature,
            code_signature_size,
            linkedit_size: file_end
                .checked_sub(fileoff)
                .context("Mach-O __LINKEDIT end precedes its start")?,
            file_end,
            signature_identifier,
        })
    }

    /// Append the payload to `image`, which ends where the link-edit data
    /// starts, zeroing only the padding between pieces and the signature
    /// space: zeroing the whole region first, only to overwrite it, was
    /// most of this step on a 180 MB image.
    /// Each piece of `payload` at its file offset, in file order.
    pub fn pieces<'a>(&self, payload: &LinkeditPayload<'a>) -> [(usize, &'a [u8]); 9] {
        [
            (self.rebase as usize, payload.rebase),
            (self.bind as usize, payload.bind),
            (self.chained as usize, payload.chained),
            (self.export as usize, payload.export),
            (self.function_starts as usize, payload.function_starts),
            (self.data_in_code as usize, payload.data_in_code),
            (self.symtab as usize, payload.symtab),
            (self.indirect as usize, payload.indirect),
            (self.strtab as usize, payload.strtab),
        ]
    }

    pub fn append(
        &self,
        image: &mut Vec<u8>,
        base: usize,
        payload: &LinkeditPayload<'_>,
        file_end: usize,
    ) -> Result<()> {
        // `image` holds the file from `base`, which is where the link-edit
        // data starts; offsets below are the file's.
        let file_end = file_end
            .checked_sub(base)
            .context("Mach-O link-edit data precedes the image")?;
        let LinkeditPayload {
            rebase,
            bind,
            chained,
            export,
            function_starts,
            data_in_code,
            symtab,
            indirect,
            strtab,
        } = payload;
        let mut pieces = [
            (self.rebase, *rebase),
            (self.bind, *bind),
            (self.chained, *chained),
            (self.export, *export),
            (self.function_starts, *function_starts),
            (self.data_in_code, *data_in_code),
            (self.symtab, *symtab),
            (self.indirect, *indirect),
            (self.strtab, *strtab),
        ];
        pieces.sort_by_key(|&(offset, _)| offset);
        image.reserve(file_end.saturating_sub(image.len()));
        if append_parallel(image, base, &pieces, file_end)? {
            return Ok(());
        }
        for (offset, bytes) in pieces {
            let start = usize::try_from(offset)
                .context("Mach-O linkedit offset exceeds usize")?
                .checked_sub(base)
                .context("Mach-O link-edit piece precedes the link-edit data")?;
            let end = start
                .checked_add(bytes.len())
                .context("Mach-O linkedit range overflows usize")?;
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
        anyhow::ensure!(
            image.len() <= file_end,
            "Mach-O linkedit payload exceeds the image"
        );
        image.resize(file_end, 0);
        Ok(())
    }

    #[cfg(test)]
    fn write(&self, output: &mut [u8], payload: &LinkeditPayload<'_>) -> Result<()> {
        let LinkeditPayload {
            rebase,
            bind,
            chained,
            export,
            function_starts,
            data_in_code,
            symtab,
            indirect,
            strtab,
        } = payload;
        for (offset, bytes) in [
            (self.rebase, rebase),
            (self.bind, bind),
            (self.chained, chained),
            (self.export, export),
            (self.function_starts, function_starts),
            (self.data_in_code, data_in_code),
            (self.symtab, symtab),
            (self.indirect, indirect),
            (self.strtab, strtab),
        ] {
            let start = usize::try_from(offset).context("Mach-O linkedit offset exceeds usize")?;
            let end = start
                .checked_add(bytes.len())
                .context("Mach-O linkedit range overflows usize")?;
            output
                .get_mut(start..end)
                .context("Mach-O linkedit payload exceeds the image")?
                .copy_from_slice(bytes);
        }
        Ok(())
    }
}

/// `LinkeditLayout::append` on several threads, when the pieces follow the
/// image and one another: the link-edit data is new memory, and first
/// touching 120 MB of it from one thread took 8 ms of a debug link. Returns
/// false, having written nothing, when the layout is not that simple.
fn append_parallel(
    image: &mut Vec<u8>,
    file_base: usize,
    pieces: &[(u32, &[u8])],
    file_end: usize,
) -> Result<bool> {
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
        let Some(start) = usize::try_from(offset)
            .context("Mach-O linkedit offset exceeds usize")?
            .checked_sub(file_base)
        else {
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
    let spare = image
        .spare_capacity_mut()
        .get_mut(..length)
        .context("Mach-O image reservation is too small")?;
    let shared = bald_parallel_write::SharedMut::new(spare);
    // Four writers: more faulting in these new pages contend in the kernel.
    let group = jobs.len().div_ceil(4).max(1);
    jobs.par_chunks(group)
        .flat_map_iter(|jobs| jobs.iter())
        .for_each(|&(start, source, len)| {
            // SAFETY: the jobs tile `0..length` of the reserved spare capacity
            // exactly: pieces are sorted, do not overlap (checked above), and
            // gaps and the tail are zero-filled, so each byte is written once.
            match source {
                // SAFETY: as above; `bytes` is `len` long and outside `image`.
                Some(bytes) => unsafe {
                    shared.copy_from_nonoverlapping(
                        start,
                        bytes.as_ptr().cast::<MaybeUninit<u8>>(),
                        len,
                    )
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
            bytes[start - range.start..end - range.start]
                .copy_from_slice(&piece[start - offset..end - offset]);
        }
    }
    bytes
}

/// The code-signing page hashes of `range` of the file `gather` describes;
/// `range` starts on a page, and its last page may be short.
pub fn page_hashes(pieces: &[(usize, &[u8])], range: std::ops::Range<usize>) -> Vec<[u8; 32]> {
    use rayon::prelude::*;
    let page = 1usize << bald_macho::CS_PAGE_SIZE_LOG2;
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
                    bald_sha256::sha256(&piece[start - offset..end - offset])
                }
                _ => bald_sha256::sha256(&gather(pieces, start..end)),
            }
        })
        .collect()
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

    fn payload<'a>(bytes: &'a [u8]) -> LinkeditPayload<'a> {
        LinkeditPayload {
            rebase: bytes,
            bind: &[],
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
        let page = 1usize << bald_macho::CS_PAGE_SIZE_LOG2;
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
        let error = LinkeditLayout::new(
            u64::from(u32::MAX) + 1,
            &payload(&[]),
            Path::new("a.out"),
            true,
        )
        .err()
        .expect("oversized __LINKEDIT offset should fail");
        assert!(error.to_string().contains("offset exceeds u32"), "{error}");

        let error = LinkeditLayout::new(
            u64::from(u32::MAX),
            &payload(&[0]),
            Path::new("a.out"),
            true,
        )
        .err()
        .expect("overflowing __LINKEDIT payload should fail");
        assert!(
            error.to_string().contains("rebase offset exceeds u32"),
            "{error}"
        );
    }

    #[test]
    fn linkedit_writer_checks_the_output_range() {
        let data = [1, 2, 3, 4];
        let layout = LinkeditLayout::new(0, &payload(&data), Path::new("a.out"), true).unwrap();
        let error = layout.write(&mut [0; 2], &payload(&data)).unwrap_err();
        assert!(error.to_string().contains("exceeds the image"), "{error}");
    }
}
