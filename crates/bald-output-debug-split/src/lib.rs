//! `--separate-debug-file`: split a finished image into a stripped program and a debug file, joined by `.gnu_debuglink`.
//!
//! This is `objcopy --only-keep-debug` + `--strip-debug` + `--add-gnu-debuglink` done in the linker, which is what mold's flag of the
//! same name does. It runs on the written image rather than inside layout,
//! for one reason: the two files must agree about every address, and the only
//! way to be certain of that is to derive both from the same bytes.
//!
//! Both files are produced by one rewriter with different verdicts per section. The debug file keeps the debug sections, the symbol table and the
//! notes, and turns every other allocated section into `SHT_NOBITS` with its address and size intact — a map of the program with the program taken out.
//! The stripped file is the reverse, plus the `.gnu_debuglink` section naming
//! its partner and carrying its CRC.

use anyhow::{Context, Result, bail};
use bald_binary_read::endian::Endian;
#[cfg(test)]
use bald_binary_read::read_u64_le;
use bald_binary_read::slice_u64;
use bald_elf_section_table::{Image, Numbering, Shdr, parse, write_shdr, write_trailing_shdrs};
use bald_elf_types::{SHF_ALLOC, SHT_GROUP, SHT_NOBITS, SHT_NOTE, SHT_NULL, SHT_REL, SHT_RELA};
use bald_error::implementation::integer_context as int_context;

mod symtab;

/// What the rewriter does with one input section.
#[derive(Clone, Copy, PartialEq)]
enum Verdict {
    /// Keep the header and the bytes.
    Content,
    /// Keep the header, drop the bytes, become `SHT_NOBITS`.
    NoBits,
    /// Drop it entirely.
    Drop,
}

fn is_debug_name(name: &[u8]) -> bool {
    name.starts_with(b".debug_")
        || name.starts_with(b".zdebug_")
        || name == b".gdb_index"
        || name.starts_with(b".stab")
}

/// Rebuild an ELF from `data`, keeping each section as `verdict` says and
/// optionally appending one new non-allocated section.
///
/// Section indices move when sections are dropped, so `sh_link`/`sh_info`
/// are remapped; a link to a dropped section becomes zero, which is what
/// `SHN_UNDEF` means there.
fn rewrite(
    data: &[u8],
    image: &Image,
    verdict: impl Fn(usize, &Shdr) -> Verdict,
    extra: Option<(&[u8], &[u8])>,
) -> Result<Vec<u8>> {
    if extra.is_some_and(|(name, _)| name.contains(&0)) {
        bail!("ELF extra-section name contains a NUL byte");
    }
    // The image's own .shstrtab gives way to the fresh one appended below.
    let format = image.format;
    let mut verdicts: Vec<Verdict> = image
        .shdrs
        .iter()
        .enumerate()
        .map(|(i, sh)| {
            if i == image.shstrndx {
                Verdict::Drop
            } else {
                verdict(i, sh)
            }
        })
        .collect();
    // A section group whose members all go goes too, as with
    // `strip --strip-debug` (gcc -g3's `wm4.*` groups of .debug_macro).
    for (i, sh) in image.shdrs.iter().enumerate() {
        if sh.sh_type == SHT_GROUP
            && let Some(members) =
                slice_u64(data, sh.sh_offset, sh.sh_size).and_then(|body| body.get(4..))
            && !members.is_empty()
            && (members.as_chunks::<4>().0.iter()).all(|m| {
                let m = format.endian.read32(m, 0).unwrap_or_default() as usize;
                verdicts.get(m) == Some(&Verdict::Drop)
            })
        {
            verdicts[i] = Verdict::Drop;
        }
    }
    // Old index -> new index. Section 0 is always kept.
    let mut new_index = vec![0u32; image.shdrs.len()];
    let mut kept: Vec<usize> = Vec::with_capacity(image.shdrs.len());
    for (i, v) in verdicts.iter().enumerate() {
        if i == 0 || *v != Verdict::Drop {
            new_index[i] = u32::try_from(kept.len())
                .map_err(|e| int_context(e, "rewritten ELF section index exceeds u32"))?;
            kept.push(i);
        }
    }
    // The symbols follow their sections, and those of a dropped section go.
    let dropped: Vec<bool> = (verdicts.iter().enumerate())
        .map(|(i, v)| i != 0 && *v == Verdict::Drop)
        .collect();
    let symbols = symtab::rewrite_symbols(data, format, &image.shdrs, &kept, &dropped, &new_index)?;
    let shstrndx = kept
        .len()
        .checked_add(usize::from(extra.is_some()))
        .context("rewritten ELF section count overflows usize")?;
    let shnum = shstrndx
        .checked_add(1)
        .context("rewritten ELF section count overflows usize")?;
    let numbering = Numbering::new(shnum, shstrndx)?;

    // Fresh .shstrtab: the kept names, the new section's name, and the
    // string table's own name.
    let mut shstrtab: Vec<u8> = vec![0];
    let mut name_off: Vec<u32> = vec![0; image.shdrs.len()];
    for &i in &kept {
        if i == 0 {
            continue;
        }
        name_off[i] = u32::try_from(shstrtab.len())
            .map_err(|e| int_context(e, "ELF section-name table exceeds u32"))?;
        shstrtab.extend_from_slice(&image.shdrs[i].name);
        shstrtab.push(0);
    }
    let extra_name_off = extra
        .map(|(name, _)| -> Result<_> {
            let off = u32::try_from(shstrtab.len())
                .map_err(|e| int_context(e, "ELF section-name table exceeds u32"))?;
            shstrtab.extend_from_slice(name);
            shstrtab.push(0);
            Ok(off)
        })
        .transpose()?;
    let shstrtab_name_off = u32::try_from(shstrtab.len())
        .map_err(|e| int_context(e, "ELF section-name table exceeds u32"))?;
    shstrtab.extend_from_slice(b".shstrtab");
    shstrtab.push(0);
    u32::try_from(shstrtab.len())
        .map_err(|e| int_context(e, "ELF section-name table exceeds u32"))?;

    // Everything ALLOCATED that survives keeps the file offset it already
    // has. That is what makes the program headers copyable verbatim — a
    // segment's file range still holds exactly what it held — and it is why
    // this rewriter never has to reason about page congruence or about which
    // section a PT_LOAD happens to cover. Only the non-allocated sections
    // move, and no segment maps those.
    let header_end = image
        .phdrs
        .len()
        .checked_mul(format.phdr_size())
        .and_then(|size| image.phoff.checked_add(size))
        .map(|end| end.max(image.ehdr.len()))
        .context("ELF header range overflows usize")?;
    let mut prefix_end =
        u64::try_from(header_end).map_err(|e| int_context(e, "ELF header range exceeds u64"))?;
    for &i in &kept {
        let sh = &image.shdrs[i];
        if verdicts[i] == Verdict::Content
            && sh.sh_type != SHT_NOBITS
            && sh.sh_flags & SHF_ALLOC != 0
        {
            let end = sh
                .sh_offset
                .checked_add(sh.sh_size)
                .context("allocated ELF section range overflows u64")?;
            prefix_end = prefix_end.max(end);
        }
    }
    let prefix_end = usize::try_from(prefix_end)
        .map_err(|e| int_context(e, "ELF content prefix exceeds usize"))?;
    if prefix_end > data.len() {
        bail!("allocated ELF content prefix exceeds the image");
    }

    let capacity = prefix_end
        .checked_add(data.len() / 4)
        .and_then(|size| size.checked_add(4096))
        .context("rewritten ELF capacity overflows usize")?;
    let mut out: Vec<u8> = Vec::with_capacity(capacity);
    out.extend_from_slice(&data[..prefix_end]);

    let align_to = |out: &mut Vec<u8>, align: u64| -> Result<()> {
        let align = usize::try_from(align.max(1))
            .map_err(|e| int_context(e, "ELF alignment exceeds usize"))?;
        let pad = (align - out.len() % align) % align;
        let end = out
            .len()
            .checked_add(pad)
            .context("aligned ELF offset overflows usize")?;
        out.resize(end, 0);
        Ok(())
    };

    // The non-allocated survivors, repacked in their original order. This is
    // where the file shrinks: the debug sections the program file dropped
    // simply are not here.
    let mut new_offset = vec![0u64; image.shdrs.len()];
    for &i in &kept {
        let sh = &image.shdrs[i];
        if i == 0 || verdicts[i] != Verdict::Content || sh.sh_type == SHT_NOBITS {
            continue;
        }
        if sh.sh_flags & SHF_ALLOC != 0 {
            new_offset[i] = sh.sh_offset;
            continue;
        }
        align_to(&mut out, sh.sh_addralign)?;
        new_offset[i] = u64::try_from(out.len())
            .map_err(|e| int_context(e, "rewritten ELF offset exceeds u64"))?;
        match &symbols.bytes[i] {
            Some(bytes) => out.extend_from_slice(bytes),
            None => out.extend_from_slice(
                slice_u64(data, sh.sh_offset, sh.sh_size)
                    .context("ELF section contents are outside the image")?,
            ),
        }
    }
    let extra_offset = extra
        .map(|(_, body)| -> Result<_> {
            align_to(&mut out, 8)?;
            let off = u64::try_from(out.len())
                .map_err(|e| int_context(e, "ELF extra-section offset exceeds u64"))?;
            out.extend_from_slice(body);
            Ok(off)
        })
        .transpose()?;
    let shstrtab_offset = u64::try_from(out.len())
        .map_err(|e| int_context(e, "ELF section-name table offset exceeds u64"))?;
    out.extend_from_slice(&shstrtab);
    align_to(&mut out, 8)?;
    let shoff = u64::try_from(out.len())
        .map_err(|e| int_context(e, "ELF section-header offset exceeds u64"))?;

    let section_header_bytes = shnum
        .checked_mul(format.shdr_size())
        .context("rewritten ELF section-header table size overflows usize")?;
    out.len()
        .checked_add(section_header_bytes)
        .context("rewritten ELF size overflows usize")?;
    out.try_reserve(section_header_bytes)
        .context("cannot reserve rewritten ELF section-header table")?;
    for &i in &kept {
        let sh = &image.shdrs[i];
        if i == 0 {
            numbering.write_null(format, &mut out)?;
            continue;
        }
        let nobits = verdicts[i] == Verdict::NoBits || sh.sh_type == SHT_NOBITS;
        let sh_type = if nobits && sh.sh_type != SHT_NOBITS {
            SHT_NOBITS
        } else {
            sh.sh_type
        };
        // A NOBITS section keeps an offset only as a hint about where its
        // contents used to be; clamp it into the file so a reader that trusts
        // it cannot walk off the end.
        let offset = if nobits {
            sh.sh_offset.min(shstrtab_offset)
        } else {
            new_offset[i]
        };
        let link = if sh.sh_link != 0 {
            new_index[usize::try_from(sh.sh_link)
                .map_err(|e| int_context(e, "ELF linked-section index exceeds usize"))?]
        } else {
            0
        };
        // sh_info is a section index only for the relocation section types.
        let info = if matches!(sh.sh_type, SHT_RELA | SHT_REL) && sh.sh_info != 0 {
            new_index[usize::try_from(sh.sh_info).map_err(|error| {
                int_context(error, "ELF relocation target-section index exceeds usize")
            })?]
        } else {
            symbols.info[i].unwrap_or(sh.sh_info)
        };
        let size = match (&symbols.bytes[i], nobits) {
            (Some(bytes), false) => u64::try_from(bytes.len())
                .map_err(|e| int_context(e, "ELF section size exceeds u64"))?,
            _ => sh.sh_size,
        };
        write_shdr(
            format,
            &mut out,
            name_off[i],
            sh_type,
            sh.sh_flags,
            sh.sh_addr,
            offset,
            size,
            link,
            info,
            sh.sh_addralign,
            sh.sh_entsize,
        )?;
    }
    let appended = match (extra_name_off, extra_offset, extra) {
        (Some(name), Some(offset), Some((_, body))) => Some((name, offset, body.len())),
        _ => None,
    };
    write_trailing_shdrs(
        format,
        &mut out,
        appended,
        (shstrtab_name_off, shstrtab_offset, shstrtab.len()),
    )?;

    // Program headers. Offsets and addresses are unchanged — allocated
    // content did not move — so the only field that can be wrong is the file
    // size of a segment whose content became NOBITS, which is the debug
    // file's whole point. What survives in a segment is the headers (if it
    // starts at zero) plus the allocated sections still carrying content.
    for (pi, ph) in image.phdrs.iter().enumerate() {
        let header_end_u64 = u64::try_from(header_end)
            .map_err(|e| int_context(e, "ELF header range exceeds u64"))?;
        let segment_limit = ph
            .p_offset
            .checked_add(ph.p_filesz)
            .context("ELF program-header file range overflows u64")?;
        // The headers stay where they were: the first PT_LOAD and PT_PHDR,
        // which maps the program header table alone, keep their share.
        let mut end = if ph.p_offset < header_end_u64 {
            segment_limit.min(header_end_u64).max(ph.p_offset)
        } else {
            ph.p_offset
        };
        for &i in &kept {
            let sh = &image.shdrs[i];
            if verdicts[i] != Verdict::Content
                || sh.sh_type == SHT_NOBITS
                || sh.sh_flags & SHF_ALLOC == 0
                || sh.sh_size == 0
            {
                continue;
            }
            let section_end = sh
                .sh_offset
                .checked_add(sh.sh_size)
                .context("allocated ELF section range overflows u64")?;
            if sh.sh_offset >= ph.p_offset && section_end <= segment_limit {
                end = end.max(section_end);
            }
        }
        let p_filesz = end.saturating_sub(ph.p_offset);
        format.patch_filesz(&mut out, image.phoff, pi, p_filesz)?;
    }

    // Finally the ELF header's own pointers. Only the section header table
    // moved.
    format.patch_header(&mut out, shoff, numbering.e_shnum, numbering.e_shstrndx)?;
    Ok(out)
}

/// The `.gnu_debuglink` payload: the debug file's name, NUL-terminated and
/// padded to a four-byte boundary, then the CRC of its contents.
fn debuglink_body(name: &[u8], crc: u32, endian: Endian) -> Result<Vec<u8>> {
    if name.contains(&0) {
        bail!("debuglink file name contains a NUL byte");
    }
    let mut body = name.to_vec();
    body.push(0);
    while !body.len().is_multiple_of(4) {
        body.push(0);
    }
    body.extend_from_slice(&endian.bytes32(crc));
    Ok(body)
}

/// The CRC-32 gdb checks a debug file against: the zlib/gzip polynomial,
/// which is also the one `objcopy --add-gnu-debuglink` computes.
fn crc32(data: &[u8]) -> u32 {
    crc32fast::hash(data)
}

/// One section's bytes in a written image, by name, with its `sh_flags`
/// (which say whether those bytes are compressed).
pub fn section<'a>(data: &'a [u8], name: &[u8]) -> Result<Option<(&'a [u8], u64)>> {
    let image = parse(data)?;
    for sh in &image.shdrs {
        if sh.name == name && sh.sh_type != SHT_NOBITS {
            let bytes = slice_u64(data, sh.sh_offset, sh.sh_size)
                .context("section contents are outside the image")?;
            return Ok(Some((bytes, sh.sh_flags)));
        }
    }
    Ok(None)
}

/// Whether an allocated section of a written image covers `address`.
pub fn maps_address(data: &[u8], address: u64) -> Result<bool> {
    Ok(parse(data)?.shdrs.iter().any(|sh| {
        sh.sh_flags & SHF_ALLOC != 0 && sh.sh_addr <= address && address - sh.sh_addr < sh.sh_size
    }))
}

/// Rewrite an image with one non-allocated section added and, optionally,
/// some dropped. `--gdb-index` uses this to put the index it built from the
/// finished DWARF back into the file it read.
pub fn add_section(data: &[u8], drop_names: &[&[u8]], name: &[u8], body: &[u8]) -> Result<Vec<u8>> {
    let image = parse(data)?;
    rewrite(
        data,
        &image,
        |_, sh| {
            if drop_names.contains(&sh.name.as_slice())
                || (matches!(sh.sh_type, SHT_REL | SHT_RELA)
                    && sh.sh_info != 0
                    && image
                        .shdrs
                        .get(sh.sh_info as usize)
                        .is_some_and(|target| drop_names.contains(&target.name.as_slice())))
            {
                Verdict::Drop
            } else {
                Verdict::Content
            }
        },
        Some((name, body)),
    )
}

/// A replacement for the non-allocated tail of a finished ELF image.
///
/// `at..` may be overwritten with `head`, the new section's `body_len` body
/// bytes and `rest`, and truncated after `rest`. The three ELF-header fields
/// are patched only after the tail is safely written; with extended
/// numbering, `rest`'s section 0 holds the count or name-table index.
pub struct SectionTail {
    pub at: u64,
    pub head: Vec<u8>,
    pub body_len: usize,
    pub rest: Vec<u8>,
    pub section_headers: u64,
    pub section_count: u16,
    pub section_names: u16,
}

/// Plan an in-place addition of one non-allocated section.
///
/// Allocated content and all existing non-allocated section bodies stay at
/// their current offsets. The old section-header table is replaced by the new
/// body, a fresh section-name table, and a fresh header table. Sections named
/// in `drop_names` become anonymous `SHT_NULL` holes so every other section
/// index, and therefore every cross-reference, remains stable.
pub fn add_section_tail(
    data: &[u8],
    drop_names: &[&[u8]],
    name: &[u8],
    body_len: usize,
) -> Result<SectionTail> {
    if name.contains(&0) {
        bail!("ELF extra-section name contains a NUL byte");
    }
    let image = parse(data)?;
    let format = image.format;
    let old_shoff = format
        .word(data, format.shoff_at())
        .context("truncated ELF header")?;
    // The fresh name table replaces the image's own: last in the table, as
    // bald writes it, its header goes to the new section; elsewhere it
    // becomes a hole like the dropped sections.
    // Section 0 is skipped: with extended numbering its sh_link is the
    // name table's index, not a link to it.
    let names = image.shstrndx;
    let reused = names + 1 == image.shdrs.len()
        && names != 0
        && !(image.shdrs.iter().skip(1)).any(|section| section.sh_link as usize == names);
    let old_count = image.shdrs.len() - usize::from(reused);
    let extra_index = old_count;
    let shstr_index = extra_index
        .checked_add(1)
        .context("ELF section count overflows usize")?;
    let section_count = shstr_index
        .checked_add(1)
        .context("ELF section count overflows usize")?;
    let numbering = Numbering::new(section_count, shstr_index)?;

    let dropped: Vec<bool> = (image.shdrs.iter().enumerate())
        .map(|(index, section)| index == names || drop_names.contains(&section.name.as_slice()))
        .collect();

    // All existing section bodies must survive. Bald normally writes its
    // section-header table last, so reuse that offset; unusual but valid ELF
    // layouts fall back to appending after the original file instead.
    let mut content_end = u64::try_from(format.ehdr_size())
        .map_err(|e| int_context(e, "ELF header size exceeds u64"))?;
    for section in &image.shdrs {
        if !matches!(section.sh_type, SHT_NOBITS | SHT_NULL) {
            content_end = content_end.max(
                section
                    .sh_offset
                    .checked_add(section.sh_size)
                    .context("ELF section range overflows u64")?,
            );
        }
    }
    let at = if content_end <= old_shoff {
        old_shoff
    } else {
        u64::try_from(data.len()).map_err(|e| int_context(e, "ELF image size exceeds u64"))?
    };

    // Fresh names let dropped sections disappear without compacting the
    // header table and changing indices used by sh_link/sh_info.
    let mut shstrtab = vec![0u8];
    let mut name_offsets = vec![0u32; old_count];
    for (index, section) in image.shdrs.iter().enumerate().skip(1) {
        if dropped[index] {
            continue;
        }
        name_offsets[index] = u32::try_from(shstrtab.len())
            .map_err(|e| int_context(e, "ELF section-name table exceeds u32"))?;
        shstrtab.extend_from_slice(&section.name);
        shstrtab.push(0);
    }
    let extra_name = u32::try_from(shstrtab.len())
        .map_err(|e| int_context(e, "ELF section-name table exceeds u32"))?;
    shstrtab.extend_from_slice(name);
    shstrtab.push(0);
    let shstrtab_name = u32::try_from(shstrtab.len())
        .map_err(|e| int_context(e, "ELF section-name table exceeds u32"))?;
    shstrtab.extend_from_slice(b".shstrtab\0");

    // The body is written by the caller between `head` and `rest`; `rest`
    // offsets are absolute, counting the body.
    let head = vec![0u8; usize::try_from((4 - at % 4) % 4).context("ELF padding exceeds usize")?];
    let body_offset = at
        .checked_add(head.len() as u64)
        .context("ELF extra-section offset overflows u64")?;
    let rest_base = body_offset
        .checked_add(
            u64::try_from(body_len)
                .map_err(|e| int_context(e, "ELF extra-section size exceeds u64"))?,
        )
        .context("ELF tail offset overflows u64")?;
    let mut bytes = Vec::with_capacity(
        shstrtab
            .len()
            .checked_add(section_count * format.shdr_size())
            .and_then(|size| size.checked_add(8))
            .context("ELF tail size overflows usize")?,
    );
    let shstrtab_offset = rest_base;
    bytes.extend_from_slice(&shstrtab);
    let padding = (8 - (rest_base + bytes.len() as u64) % 8) % 8;
    bytes.resize(bytes.len() + padding as usize, 0);
    let section_headers = rest_base
        .checked_add(
            u64::try_from(bytes.len()).map_err(|e| int_context(e, "ELF tail size exceeds u64"))?,
        )
        .context("ELF section-header offset overflows u64")?;

    for (index, section) in image.shdrs.iter().enumerate().take(old_count) {
        if index == 0 {
            numbering.write_null(format, &mut bytes)?;
            continue;
        }
        if dropped[index] {
            write_shdr(format, &mut bytes, 0, SHT_NULL, 0, 0, 0, 0, 0, 0, 0, 0)?;
            continue;
        }
        let link = if section.sh_link != 0
            && dropped[usize::try_from(section.sh_link)
                .map_err(|e| int_context(e, "ELF linked-section index exceeds usize"))?]
        {
            0
        } else {
            section.sh_link
        };
        let info = if matches!(section.sh_type, SHT_RELA | SHT_REL)
            && section.sh_info != 0
            && dropped[usize::try_from(section.sh_info).map_err(|error| {
                int_context(error, "ELF relocation target-section index exceeds usize")
            })?] {
            0
        } else {
            section.sh_info
        };
        write_shdr(
            format,
            &mut bytes,
            name_offsets[index],
            section.sh_type,
            section.sh_flags,
            section.sh_addr,
            section.sh_offset,
            section.sh_size,
            link,
            info,
            section.sh_addralign,
            section.sh_entsize,
        )?;
    }
    write_trailing_shdrs(
        format,
        &mut bytes,
        Some((extra_name, body_offset, body_len)),
        (shstrtab_name, shstrtab_offset, shstrtab.len()),
    )?;

    Ok(SectionTail {
        at,
        head,
        body_len,
        rest: bytes,
        section_headers,
        section_count: numbering.e_shnum,
        section_names: numbering.e_shstrndx,
    })
}

/// Split a written image. Returns the debug file's bytes and the stripped
/// program's bytes, in that order — the CRC in the program's
/// `.gnu_debuglink` is over the debug file, so it has to exist first.
pub fn split(data: &[u8], debug_name: &[u8]) -> Result<(Vec<u8>, Vec<u8>)> {
    let image = parse(data)?;
    let debug = rewrite(
        data,
        &image,
        |_, sh| {
            // Notes are kept whole (objcopy does, and a build-id in the
            // debug file is how some tools pair the two), as is anything
            // that was never allocated: the debug sections themselves, the
            // symbol table, the comment.
            if sh.sh_type == SHT_NOTE || sh.sh_flags & SHF_ALLOC == 0 {
                Verdict::Content
            } else {
                Verdict::NoBits
            }
        },
        None,
    )?;
    let crc = crc32(&debug);
    // A relocation section for a dropped section goes with it: left behind
    // (as in a partial link), its `sh_info` would point at nothing.
    let mut dropped: Vec<bool> = image
        .shdrs
        .iter()
        .map(|sh| is_debug_name(&sh.name))
        .collect();
    for i in 0..image.shdrs.len() {
        let sh = &image.shdrs[i];
        if matches!(sh.sh_type, SHT_RELA | SHT_REL)
            && dropped.get(usize::try_from(sh.sh_info).map_err(|error| {
                int_context(error, "ELF relocation target-section index exceeds usize")
            })?) == Some(&true)
        {
            dropped[i] = true;
        }
    }
    let debuglink = debuglink_body(debug_name, crc, image.format.endian)?;
    let program = rewrite(
        data,
        &image,
        |i, _| {
            if dropped[i] {
                Verdict::Drop
            } else {
                Verdict::Content
            }
        },
        Some((b".gnu_debuglink", &debuglink)),
    )?;
    Ok((debug, program))
}

#[cfg(test)]
mod tests {
    use super::*;
    use bald_elf_section_table::{EHDR_SIZE, SHDR_SIZE};
    use bald_elf_types::SHT_STRTAB;

    /// The value objcopy writes: gdb rejects a debug file whose CRC does not
    /// match, so this is not a formality.
    #[test]
    fn crc32_matches_zlib() {
        assert_eq!(crc32(b""), 0);
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
        assert_eq!(crc32(b"The quick brown fox"), 0xB74574DE);
    }

    #[test]
    fn debuglink_body_is_padded_then_crc() {
        let body = debuglink_body(b"prog.dbg", 0x1234_5678, Endian::Little).unwrap();
        assert_eq!(body.len(), 16);
        assert_eq!(&body[..9], b"prog.dbg\0");
        assert_eq!(&body[12..], &0x1234_5678u32.to_le_bytes());
        assert!(debuglink_body(b"bad\0name", 0, Endian::Little).is_err());
    }

    #[test]
    fn malformed_tables_are_errors_not_panics() {
        let mut elf = vec![0u8; EHDR_SIZE];
        elf[..6].copy_from_slice(b"\x7fELF\x02\x01");
        elf[40..48].copy_from_slice(&u64::MAX.to_le_bytes());
        elf[58..60].copy_from_slice(&u16::try_from(SHDR_SIZE).unwrap().to_le_bytes());
        elf[60..62].copy_from_slice(&1u16.to_le_bytes());
        assert!(parse(&elf).is_err());
    }

    fn minimal_elf(section_alignment: u64, section_link: u32) -> Vec<u8> {
        let shoff = EHDR_SIZE;
        let shstrtab = shoff + SHDR_SIZE * 2;
        let mut elf = vec![0u8; shstrtab + 11];
        elf[..6].copy_from_slice(b"\x7fELF\x02\x01");
        elf[40..48].copy_from_slice(&u64::try_from(shoff).unwrap().to_le_bytes());
        elf[58..60].copy_from_slice(&u16::try_from(SHDR_SIZE).unwrap().to_le_bytes());
        elf[60..62].copy_from_slice(&2u16.to_le_bytes());
        elf[62..64].copy_from_slice(&1u16.to_le_bytes());

        let sh = shoff + SHDR_SIZE;
        elf[sh..sh + 4].copy_from_slice(&1u32.to_le_bytes());
        elf[sh + 4..sh + 8].copy_from_slice(&SHT_STRTAB.to_le_bytes());
        elf[sh + 24..sh + 32].copy_from_slice(&u64::try_from(shstrtab).unwrap().to_le_bytes());
        elf[sh + 32..sh + 40].copy_from_slice(&11u64.to_le_bytes());
        elf[sh + 40..sh + 44].copy_from_slice(&section_link.to_le_bytes());
        elf[sh + 48..sh + 56].copy_from_slice(&section_alignment.to_le_bytes());
        elf[shstrtab..].copy_from_slice(b"\0.shstrtab\0");
        elf
    }

    #[test]
    fn rejects_invalid_section_metadata() {
        assert!(parse(&minimal_elf(3, 0)).is_err());
        assert!(parse(&minimal_elf(1, 2)).is_err());
    }

    #[test]
    fn minimal_image_round_trips_through_rewriter() {
        let elf = minimal_elf(1, 0);
        let rewritten = add_section(&elf, &[], b".extra", b"payload").unwrap();
        assert_eq!(
            section(&rewritten, b".extra")
                .unwrap()
                .map(|(bytes, _)| bytes),
            Some(&b"payload"[..])
        );
    }

    #[test]
    fn header_segments_keep_their_file_size() {
        // PT_PHDR maps the program-header table alone, at e_phoff, and no
        // section covers it; the first PT_LOAD maps every header from 0.
        let (phoff, phdrs) = (EHDR_SIZE, 2 * 56);
        let shoff = phoff + phdrs;
        let shstrtab = shoff + SHDR_SIZE * 2;
        let mut elf = vec![0u8; shstrtab + 11];
        elf[..6].copy_from_slice(b"\x7fELF\x02\x01");
        elf[32..40].copy_from_slice(&(phoff as u64).to_le_bytes());
        elf[40..48].copy_from_slice(&(shoff as u64).to_le_bytes());
        elf[54..56].copy_from_slice(&56u16.to_le_bytes());
        elf[56..58].copy_from_slice(&2u16.to_le_bytes());
        elf[58..60].copy_from_slice(&u16::try_from(SHDR_SIZE).unwrap().to_le_bytes());
        elf[60..62].copy_from_slice(&2u16.to_le_bytes());
        elf[62..64].copy_from_slice(&1u16.to_le_bytes());
        for (i, (p_type, offset, size)) in [(6u32, phoff, phdrs), (1, 0, shoff)]
            .into_iter()
            .enumerate()
        {
            let ph = phoff + i * 56;
            elf[ph..ph + 4].copy_from_slice(&p_type.to_le_bytes());
            elf[ph + 8..ph + 16].copy_from_slice(&(offset as u64).to_le_bytes());
            elf[ph + 32..ph + 40].copy_from_slice(&(size as u64).to_le_bytes());
            elf[ph + 40..ph + 48].copy_from_slice(&(size as u64).to_le_bytes());
        }
        let sh = shoff + SHDR_SIZE;
        elf[sh..sh + 4].copy_from_slice(&1u32.to_le_bytes());
        elf[sh + 4..sh + 8].copy_from_slice(&SHT_STRTAB.to_le_bytes());
        elf[sh + 24..sh + 32].copy_from_slice(&(shstrtab as u64).to_le_bytes());
        elf[sh + 32..sh + 40].copy_from_slice(&11u64.to_le_bytes());
        elf[sh + 48..sh + 56].copy_from_slice(&1u64.to_le_bytes());
        elf[shstrtab..].copy_from_slice(b"\0.shstrtab\0");
        let rewritten = add_section(&elf, &[], b".extra", b"payload").unwrap();
        let sizes: Vec<u64> = parse(&rewritten)
            .unwrap()
            .phdrs
            .iter()
            .map(|ph| ph.p_filesz)
            .collect();
        assert_eq!(sizes, [phdrs as u64, shoff as u64]);
    }

    fn apply_tail(mut elf: Vec<u8>, tail: SectionTail, body: &[u8]) -> Vec<u8> {
        assert_eq!(body.len(), tail.body_len);
        let at = usize::try_from(tail.at).unwrap();
        elf.truncate(at);
        elf.extend_from_slice(&tail.head);
        elf.extend_from_slice(body);
        elf.extend_from_slice(&tail.rest);
        elf[40..48].copy_from_slice(&tail.section_headers.to_le_bytes());
        elf[60..62].copy_from_slice(&tail.section_count.to_le_bytes());
        elf[62..64].copy_from_slice(&tail.section_names.to_le_bytes());
        elf
    }

    #[test]
    fn section_tail_reuses_old_headers_and_leaves_indices_stable() {
        // `add_section` produces the normal shape: every section body before
        // the final header table. The tail planner should overwrite that
        // table, hide the named old section with an SHT_NULL hole, and make
        // both the new body and the untouched original string table readable.
        let elf = add_section(&minimal_elf(1, 0), &[], b".old", b"old body").unwrap();
        let old_shoff = read_u64_le(&elf, 40).unwrap();
        let tail = add_section_tail(&elf, &[b".old"], b".new", b"new body".len()).unwrap();
        assert_eq!(tail.at, old_shoff);
        let rewritten = apply_tail(elf, tail, b"new body");
        assert_eq!(section(&rewritten, b".old").unwrap(), None);
        assert_eq!(
            section(&rewritten, b".new")
                .unwrap()
                .map(|(bytes, _)| bytes),
            Some(&b"new body"[..])
        );
    }
}
