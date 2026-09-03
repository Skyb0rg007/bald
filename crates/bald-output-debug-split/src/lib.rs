//! `--separate-debug-file`: split a finished image into a stripped program
//! and a debug file, joined by `.gnu_debuglink`.
//!
//! This is `objcopy --only-keep-debug` + `--strip-debug` +
//! `--add-gnu-debuglink` done in the linker, which is what mold's flag of the
//! same name does. It runs on the written image rather than inside layout,
//! for one reason: the two files must agree about every address, and the only
//! way to be certain of that is to derive both from the same bytes.
//!
//! Both files are produced by one rewriter with different verdicts per
//! section. The debug file keeps the debug sections, the symbol table and the
//! notes, and turns every other allocated section into `SHT_NOBITS` with its
//! address and size intact — a map of the program with the program taken out.
//! The stripped file is the reverse, plus the `.gnu_debuglink` section naming
//! its partner and carrying its CRC.

use anyhow::{Context, Result, bail};
use bald_binary_read::{array_end, read_u16_le, read_u32_le, read_u64_le, slice_u64};
use bald_elf::{SHF_ALLOC, SHT_NOBITS, SHT_NOTE, SHT_NULL, SHT_PROGBITS, SHT_RELA, SHT_STRTAB};

const EHDR_SIZE: usize = 64;
const PHDR_SIZE: usize = 56;
const SHDR_SIZE: usize = 64;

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

struct Shdr {
    name: Vec<u8>,
    sh_type: u32,
    sh_flags: u64,
    sh_addr: u64,
    sh_offset: u64,
    sh_size: u64,
    sh_link: u32,
    sh_info: u32,
    sh_addralign: u64,
    sh_entsize: u64,
}

struct Phdr {
    p_offset: u64,
    p_filesz: u64,
}

struct Image {
    ehdr: Vec<u8>,
    phdrs: Vec<Phdr>,
    shdrs: Vec<Shdr>,
}

fn parse(data: &[u8]) -> Result<Image> {
    if data.len() < EHDR_SIZE || &data[..4] != b"\x7fELF" || data[4] != 2 || data[5] != 1 {
        bail!("--separate-debug-file: the output is not a little-endian 64-bit ELF image");
    }
    let e_phoff = usize::try_from(read_u64_le(data, 32).context("truncated ELF header")?)
        .context("program-header offset does not fit this host")?;
    let e_shoff = usize::try_from(read_u64_le(data, 40).context("truncated ELF header")?)
        .context("section-header offset does not fit this host")?;
    let e_phentsize = usize::from(read_u16_le(data, 54).context("truncated ELF header")?);
    let e_phnum = usize::from(read_u16_le(data, 56).context("truncated ELF header")?);
    let e_shentsize = usize::from(read_u16_le(data, 58).context("truncated ELF header")?);
    let e_shnum = usize::from(read_u16_le(data, 60).context("truncated ELF header")?);
    let e_shstrndx = usize::from(read_u16_le(data, 62).context("truncated ELF header")?);
    if e_shnum == 0 || e_shoff == 0 {
        bail!("--separate-debug-file: the output has no section headers");
    }
    if e_shentsize != SHDR_SIZE || (e_phnum != 0 && e_phentsize != PHDR_SIZE) {
        bail!("--separate-debug-file: unexpected header sizes in the output");
    }
    array_end(data, e_phoff, e_phnum, PHDR_SIZE)
        .context("--separate-debug-file: truncated program-header table")?;
    array_end(data, e_shoff, e_shnum, SHDR_SIZE)
        .context("--separate-debug-file: truncated section-header table")?;
    if e_shstrndx >= e_shnum {
        bail!("--separate-debug-file: invalid section-name table index");
    }
    let phdrs = (0..e_phnum)
        .map(|i| {
            let o = e_phoff + i * PHDR_SIZE;
            Ok(Phdr {
                p_offset: read_u64_le(data, o + 8).context("truncated program header")?,
                p_filesz: read_u64_le(data, o + 32).context("truncated program header")?,
            })
        })
        .collect::<Result<Vec<_>>>()?;
    // Section names come out of the image's own .shstrtab; the rewriter
    // builds a fresh one, because both files drop sections and one of them
    // adds a name.
    let strtab = {
        let o = e_shoff + e_shstrndx * SHDR_SIZE;
        let off = read_u64_le(data, o + 24).context("truncated section-name header")?;
        let size = read_u64_le(data, o + 32).context("truncated section-name header")?;
        slice_u64(data, off, size).context("section-name table is outside the image")?
    };
    let name_at = |idx: usize| -> Result<Vec<u8>> {
        let tail = strtab
            .get(idx..)
            .context("section name offset is outside the string table")?;
        let length = tail
            .iter()
            .position(|&b| b == 0)
            .context("unterminated section name")?;
        Ok(tail[..length].to_vec())
    };
    let shdrs = (0..e_shnum)
        .map(|i| {
            let o = e_shoff + i * SHDR_SIZE;
            let name_index =
                usize::try_from(read_u32_le(data, o).context("truncated section header")?)
                    .context("section-name offset does not fit this host")?;
            Ok(Shdr {
                name: name_at(name_index)?,
                sh_type: read_u32_le(data, o + 4).context("truncated section header")?,
                sh_flags: read_u64_le(data, o + 8).context("truncated section header")?,
                sh_addr: read_u64_le(data, o + 16).context("truncated section header")?,
                sh_offset: read_u64_le(data, o + 24).context("truncated section header")?,
                sh_size: read_u64_le(data, o + 32).context("truncated section header")?,
                sh_link: read_u32_le(data, o + 40).context("truncated section header")?,
                sh_info: read_u32_le(data, o + 44).context("truncated section header")?,
                sh_addralign: read_u64_le(data, o + 48).context("truncated section header")?,
                sh_entsize: read_u64_le(data, o + 56).context("truncated section header")?,
            })
        })
        .collect::<Result<Vec<_>>>()?;
    for shdr in &shdrs {
        if shdr.sh_addralign != 0 && !shdr.sh_addralign.is_power_of_two() {
            bail!("--separate-debug-file: section alignment is not a power of two");
        }
        if shdr.sh_link != 0
            && usize::try_from(shdr.sh_link)
                .ok()
                .filter(|&index| index < shdrs.len())
                .is_none()
        {
            bail!("--separate-debug-file: invalid linked-section index");
        }
        if matches!(shdr.sh_type, SHT_RELA | 9 /* SHT_REL */)
            && shdr.sh_info != 0
            && usize::try_from(shdr.sh_info)
                .ok()
                .filter(|&index| index < shdrs.len())
                .is_none()
        {
            bail!("--separate-debug-file: invalid relocation target-section index");
        }
        if shdr.sh_type != SHT_NOBITS {
            slice_u64(data, shdr.sh_offset, shdr.sh_size)
                .context("section contents are outside the image")?;
        }
    }
    Ok(Image {
        ehdr: data[..EHDR_SIZE].to_vec(),
        phdrs,
        shdrs,
    })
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
    let verdicts: Vec<Verdict> = image
        .shdrs
        .iter()
        .enumerate()
        .map(|(i, sh)| verdict(i, sh))
        .collect();
    // Old index -> new index. Section 0 is always kept.
    let mut new_index = vec![0u32; image.shdrs.len()];
    let mut kept: Vec<usize> = Vec::with_capacity(image.shdrs.len());
    for (i, v) in verdicts.iter().enumerate() {
        if i == 0 || *v != Verdict::Drop {
            new_index[i] =
                u32::try_from(kept.len()).context("rewritten ELF section index exceeds u32")?;
            kept.push(i);
        }
    }
    let shstrndx = kept
        .len()
        .checked_add(usize::from(extra.is_some()))
        .context("rewritten ELF section count overflows usize")?;
    let shnum = shstrndx
        .checked_add(1)
        .context("rewritten ELF section count overflows usize")?;
    let shstrndx_u16 =
        u16::try_from(shstrndx).context("rewritten ELF section-name table index exceeds u16")?;
    let shnum_u16 = u16::try_from(shnum).context("rewritten ELF section count exceeds u16")?;

    // Fresh .shstrtab: the kept names, the new section's name, and the
    // string table's own name.
    let mut shstrtab: Vec<u8> = vec![0];
    let mut name_off: Vec<u32> = vec![0; image.shdrs.len()];
    for &i in &kept {
        if i == 0 {
            continue;
        }
        name_off[i] =
            u32::try_from(shstrtab.len()).context("ELF section-name table exceeds u32")?;
        shstrtab.extend_from_slice(&image.shdrs[i].name);
        shstrtab.push(0);
    }
    let extra_name_off = extra
        .map(|(name, _)| -> Result<_> {
            let off =
                u32::try_from(shstrtab.len()).context("ELF section-name table exceeds u32")?;
            shstrtab.extend_from_slice(name);
            shstrtab.push(0);
            Ok(off)
        })
        .transpose()?;
    let shstrtab_name_off =
        u32::try_from(shstrtab.len()).context("ELF section-name table exceeds u32")?;
    shstrtab.extend_from_slice(b".shstrtab");
    shstrtab.push(0);
    u32::try_from(shstrtab.len()).context("ELF section-name table exceeds u32")?;

    // Everything ALLOCATED that survives keeps the file offset it already
    // has. That is what makes the program headers copyable verbatim — a
    // segment's file range still holds exactly what it held — and it is why
    // this rewriter never has to reason about page congruence or about which
    // section a PT_LOAD happens to cover. Only the non-allocated sections
    // move, and no segment maps those.
    let header_end = image
        .phdrs
        .len()
        .checked_mul(PHDR_SIZE)
        .and_then(|size| image.ehdr.len().checked_add(size))
        .context("ELF header range overflows usize")?;
    let mut prefix_end = u64::try_from(header_end).context("ELF header range exceeds u64")?;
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
    let prefix_end = usize::try_from(prefix_end).context("ELF content prefix exceeds usize")?;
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
        let align = usize::try_from(align.max(1)).context("ELF alignment exceeds usize")?;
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
        new_offset[i] = u64::try_from(out.len()).context("rewritten ELF offset exceeds u64")?;
        let content = slice_u64(data, sh.sh_offset, sh.sh_size)
            .context("ELF section contents are outside the image")?;
        out.extend_from_slice(content);
    }
    let extra_offset = extra
        .map(|(_, body)| -> Result<_> {
            align_to(&mut out, 4)?;
            let off = u64::try_from(out.len()).context("ELF extra-section offset exceeds u64")?;
            out.extend_from_slice(body);
            Ok(off)
        })
        .transpose()?;
    let shstrtab_offset =
        u64::try_from(out.len()).context("ELF section-name table offset exceeds u64")?;
    out.extend_from_slice(&shstrtab);
    align_to(&mut out, 8)?;
    let shoff = u64::try_from(out.len()).context("ELF section-header offset exceeds u64")?;

    let write_shdr = |out: &mut Vec<u8>,
                      name: u32,
                      sh_type: u32,
                      flags: u64,
                      addr: u64,
                      offset: u64,
                      size: u64,
                      link: u32,
                      info: u32,
                      align: u64,
                      entsize: u64| {
        out.extend_from_slice(&name.to_le_bytes());
        out.extend_from_slice(&sh_type.to_le_bytes());
        out.extend_from_slice(&flags.to_le_bytes());
        out.extend_from_slice(&addr.to_le_bytes());
        out.extend_from_slice(&offset.to_le_bytes());
        out.extend_from_slice(&size.to_le_bytes());
        out.extend_from_slice(&link.to_le_bytes());
        out.extend_from_slice(&info.to_le_bytes());
        out.extend_from_slice(&align.to_le_bytes());
        out.extend_from_slice(&entsize.to_le_bytes());
    };
    let section_header_bytes = shnum
        .checked_mul(SHDR_SIZE)
        .context("rewritten ELF section-header table size overflows usize")?;
    out.len()
        .checked_add(section_header_bytes)
        .context("rewritten ELF size overflows usize")?;
    out.try_reserve(section_header_bytes)
        .context("cannot reserve rewritten ELF section-header table")?;
    for &i in &kept {
        let sh = &image.shdrs[i];
        if i == 0 {
            write_shdr(&mut out, 0, SHT_NULL, 0, 0, 0, 0, 0, 0, 0, 0);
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
            new_index
                [usize::try_from(sh.sh_link).context("ELF linked-section index exceeds usize")?]
        } else {
            0
        };
        // sh_info is a section index only for the relocation section types.
        let info = if matches!(sh.sh_type, SHT_RELA | 9 /* SHT_REL */) && sh.sh_info != 0 {
            new_index[usize::try_from(sh.sh_info)
                .context("ELF relocation target-section index exceeds usize")?]
        } else {
            sh.sh_info
        };
        write_shdr(
            &mut out,
            name_off[i],
            sh_type,
            sh.sh_flags,
            sh.sh_addr,
            offset,
            sh.sh_size,
            link,
            info,
            sh.sh_addralign,
            sh.sh_entsize,
        );
    }
    if let (Some(name), Some(offset), Some((_, body))) = (extra_name_off, extra_offset, extra) {
        write_shdr(
            &mut out,
            name,
            SHT_PROGBITS,
            0,
            0,
            offset,
            u64::try_from(body.len()).context("ELF extra-section size exceeds u64")?,
            0,
            0,
            4,
            0,
        );
    }
    write_shdr(
        &mut out,
        shstrtab_name_off,
        SHT_STRTAB,
        0,
        0,
        shstrtab_offset,
        u64::try_from(shstrtab.len()).context("ELF section-name table size exceeds u64")?,
        0,
        0,
        1,
        0,
    );

    // Program headers. Offsets and addresses are unchanged — allocated
    // content did not move — so the only field that can be wrong is the file
    // size of a segment whose content became NOBITS, which is the debug
    // file's whole point. What survives in a segment is the headers (if it
    // starts at zero) plus the allocated sections still carrying content.
    for (pi, ph) in image.phdrs.iter().enumerate() {
        let header_end_u64 = u64::try_from(header_end).context("ELF header range exceeds u64")?;
        let segment_limit = ph
            .p_offset
            .checked_add(ph.p_filesz)
            .context("ELF program-header file range overflows u64")?;
        let mut end = if ph.p_offset == 0 && ph.p_filesz >= header_end_u64 {
            header_end_u64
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
        let o = image
            .ehdr
            .len()
            .checked_add(
                pi.checked_mul(PHDR_SIZE)
                    .context("ELF program-header offset overflows usize")?,
            )
            .context("ELF program-header offset overflows usize")?;
        let field_start = o
            .checked_add(32)
            .context("ELF p_filesz offset overflows usize")?;
        let field_end = field_start
            .checked_add(8)
            .context("ELF p_filesz range overflows usize")?;
        out.get_mut(field_start..field_end)
            .context("ELF p_filesz field is outside the rewritten image")?
            .copy_from_slice(&p_filesz.to_le_bytes());
    }

    // Finally the ELF header's own pointers. Only the section header table
    // moved.
    out.get_mut(40..48)
        .context("rewritten ELF header is truncated")?
        .copy_from_slice(&shoff.to_le_bytes());
    out.get_mut(60..62)
        .context("rewritten ELF header is truncated")?
        .copy_from_slice(&shnum_u16.to_le_bytes());
    out.get_mut(62..64)
        .context("rewritten ELF header is truncated")?
        .copy_from_slice(&shstrndx_u16.to_le_bytes());
    Ok(out)
}

/// The `.gnu_debuglink` payload: the debug file's name, NUL-terminated and
/// padded to a four-byte boundary, then the CRC of its contents.
fn debuglink_body(name: &[u8], crc: u32) -> Result<Vec<u8>> {
    if name.contains(&0) {
        bail!("debuglink file name contains a NUL byte");
    }
    let mut body = name.to_vec();
    body.push(0);
    while !body.len().is_multiple_of(4) {
        body.push(0);
    }
    body.extend_from_slice(&crc.to_le_bytes());
    Ok(body)
}

/// The CRC-32 gdb checks a debug file against: the zlib/gzip polynomial,
/// which is also the one `objcopy --add-gnu-debuglink` computes.
pub fn crc32(data: &[u8]) -> u32 {
    let mut table = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let mut c = u32::try_from(i).expect("CRC table index fits u32");
        let mut k = 0;
        while k < 8 {
            c = if c & 1 != 0 {
                0xEDB8_8320 ^ (c >> 1)
            } else {
                c >> 1
            };
            k += 1;
        }
        table[i] = c;
        i += 1;
    }
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        crc = table
            [usize::try_from((crc ^ u32::from(b)) & 0xff).expect("CRC table index fits usize")]
            ^ (crc >> 8);
    }
    crc ^ 0xFFFF_FFFF
}

/// One section's bytes in a written image, by name.
pub fn section<'a>(data: &'a [u8], name: &[u8]) -> Result<Option<&'a [u8]>> {
    let image = parse(data)?;
    for sh in &image.shdrs {
        if sh.name == name && sh.sh_type != SHT_NOBITS {
            return Ok(Some(
                slice_u64(data, sh.sh_offset, sh.sh_size)
                    .context("section contents are outside the image")?,
            ));
        }
    }
    Ok(None)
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
            if drop_names.contains(&sh.name.as_slice()) {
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
/// `at..` may be overwritten and then truncated to `at + bytes.len()`. The
/// three ELF-header fields are patched only after the tail is safely written.
pub struct SectionTail {
    pub at: u64,
    pub bytes: Vec<u8>,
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
    body: &[u8],
) -> Result<SectionTail> {
    if name.contains(&0) {
        bail!("ELF extra-section name contains a NUL byte");
    }
    let image = parse(data)?;
    let old_shoff = read_u64_le(data, 40).context("truncated ELF header")?;
    let old_count = image.shdrs.len();
    let extra_index = old_count;
    let shstr_index = extra_index
        .checked_add(1)
        .context("ELF section count overflows usize")?;
    let section_count = shstr_index
        .checked_add(1)
        .context("ELF section count overflows usize")?;
    let section_count = u16::try_from(section_count).context("ELF section count exceeds u16")?;
    let section_names = u16::try_from(shstr_index).context("ELF section-name index exceeds u16")?;

    let dropped: Vec<bool> = image
        .shdrs
        .iter()
        .map(|section| drop_names.contains(&section.name.as_slice()))
        .collect();

    // All existing section bodies must survive. Bald normally writes its
    // section-header table last, so reuse that offset; unusual but valid ELF
    // layouts fall back to appending after the original file instead.
    let mut content_end = u64::try_from(EHDR_SIZE).context("ELF header size exceeds u64")?;
    for section in &image.shdrs {
        if section.sh_type != SHT_NOBITS {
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
        u64::try_from(data.len()).context("ELF image size exceeds u64")?
    };

    // Fresh names let dropped sections disappear without compacting the
    // header table and changing indices used by sh_link/sh_info.
    let mut shstrtab = vec![0u8];
    let mut name_offsets = vec![0u32; old_count];
    for (index, section) in image.shdrs.iter().enumerate().skip(1) {
        if dropped[index] {
            continue;
        }
        name_offsets[index] =
            u32::try_from(shstrtab.len()).context("ELF section-name table exceeds u32")?;
        shstrtab.extend_from_slice(&section.name);
        shstrtab.push(0);
    }
    let extra_name = u32::try_from(shstrtab.len()).context("ELF section-name table exceeds u32")?;
    shstrtab.extend_from_slice(name);
    shstrtab.push(0);
    let shstrtab_name =
        u32::try_from(shstrtab.len()).context("ELF section-name table exceeds u32")?;
    shstrtab.extend_from_slice(b".shstrtab\0");

    let mut bytes = Vec::with_capacity(
        body.len()
            .checked_add(shstrtab.len())
            .and_then(|size| size.checked_add(section_count as usize * SHDR_SIZE))
            .and_then(|size| size.checked_add(16))
            .context("ELF tail size overflows usize")?,
    );
    let align_absolute = |bytes: &mut Vec<u8>, align: u64| -> Result<()> {
        let absolute = at
            .checked_add(u64::try_from(bytes.len()).context("ELF tail size exceeds u64")?)
            .context("ELF tail offset overflows u64")?;
        let padding = (align - absolute % align) % align;
        let new_len = bytes
            .len()
            .checked_add(usize::try_from(padding).context("ELF padding exceeds usize")?)
            .context("ELF tail padding overflows usize")?;
        bytes.resize(new_len, 0);
        Ok(())
    };

    align_absolute(&mut bytes, 4)?;
    let body_offset = at
        .checked_add(u64::try_from(bytes.len()).context("ELF tail size exceeds u64")?)
        .context("ELF extra-section offset overflows u64")?;
    bytes.extend_from_slice(body);
    let shstrtab_offset = at
        .checked_add(u64::try_from(bytes.len()).context("ELF tail size exceeds u64")?)
        .context("ELF section-name offset overflows u64")?;
    bytes.extend_from_slice(&shstrtab);
    align_absolute(&mut bytes, 8)?;
    let section_headers = at
        .checked_add(u64::try_from(bytes.len()).context("ELF tail size exceeds u64")?)
        .context("ELF section-header offset overflows u64")?;

    let write_shdr = |out: &mut Vec<u8>,
                      name: u32,
                      sh_type: u32,
                      flags: u64,
                      addr: u64,
                      offset: u64,
                      size: u64,
                      link: u32,
                      info: u32,
                      align: u64,
                      entsize: u64| {
        out.extend_from_slice(&name.to_le_bytes());
        out.extend_from_slice(&sh_type.to_le_bytes());
        out.extend_from_slice(&flags.to_le_bytes());
        out.extend_from_slice(&addr.to_le_bytes());
        out.extend_from_slice(&offset.to_le_bytes());
        out.extend_from_slice(&size.to_le_bytes());
        out.extend_from_slice(&link.to_le_bytes());
        out.extend_from_slice(&info.to_le_bytes());
        out.extend_from_slice(&align.to_le_bytes());
        out.extend_from_slice(&entsize.to_le_bytes());
    };

    for (index, section) in image.shdrs.iter().enumerate() {
        if index == 0 || dropped[index] {
            write_shdr(&mut bytes, 0, SHT_NULL, 0, 0, 0, 0, 0, 0, 0, 0);
            continue;
        }
        let link = if section.sh_link != 0
            && dropped[usize::try_from(section.sh_link)
                .context("ELF linked-section index exceeds usize")?]
        {
            0
        } else {
            section.sh_link
        };
        let info = if matches!(section.sh_type, SHT_RELA | 9 /* SHT_REL */)
            && section.sh_info != 0
            && dropped[usize::try_from(section.sh_info)
                .context("ELF relocation target-section index exceeds usize")?]
        {
            0
        } else {
            section.sh_info
        };
        write_shdr(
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
        );
    }
    write_shdr(
        &mut bytes,
        extra_name,
        SHT_PROGBITS,
        0,
        0,
        body_offset,
        u64::try_from(body.len()).context("ELF extra-section size exceeds u64")?,
        0,
        0,
        4,
        0,
    );
    write_shdr(
        &mut bytes,
        shstrtab_name,
        SHT_STRTAB,
        0,
        0,
        shstrtab_offset,
        u64::try_from(shstrtab.len()).context("ELF section-name table size exceeds u64")?,
        0,
        0,
        1,
        0,
    );

    Ok(SectionTail {
        at,
        bytes,
        section_headers,
        section_count,
        section_names,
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
    // A relocation section for a dropped section goes with it. Leaving it
    // behind produces exactly what a partial link with `--separate-debug-file`
    // used to produce here: a `.rela.debug_info` whose `sh_info` points at
    // nothing, which readelf reports and a further link would have to guess
    // about.
    let mut dropped: Vec<bool> = image
        .shdrs
        .iter()
        .map(|sh| is_debug_name(&sh.name))
        .collect();
    for i in 0..image.shdrs.len() {
        let sh = &image.shdrs[i];
        if matches!(sh.sh_type, SHT_RELA | 9 /* SHT_REL */)
            && dropped.get(
                usize::try_from(sh.sh_info)
                    .context("ELF relocation target-section index exceeds usize")?,
            ) == Some(&true)
        {
            dropped[i] = true;
        }
    }
    let debuglink = debuglink_body(debug_name, crc)?;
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
        let body = debuglink_body(b"prog.dbg", 0x1234_5678).unwrap();
        assert_eq!(body.len(), 16);
        assert_eq!(&body[..9], b"prog.dbg\0");
        assert_eq!(&body[12..], &0x1234_5678u32.to_le_bytes());
        assert!(debuglink_body(b"bad\0name", 0).is_err());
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
            section(&rewritten, b".extra").unwrap(),
            Some(&b"payload"[..])
        );
    }

    fn apply_tail(mut elf: Vec<u8>, tail: SectionTail) -> Vec<u8> {
        let at = usize::try_from(tail.at).unwrap();
        elf.resize(at + tail.bytes.len(), 0);
        elf[at..].copy_from_slice(&tail.bytes);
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
        let tail = add_section_tail(&elf, &[b".old"], b".new", b"new body").unwrap();
        assert_eq!(tail.at, old_shoff);
        let rewritten = apply_tail(elf, tail);
        assert_eq!(section(&rewritten, b".old").unwrap(), None);
        assert_eq!(
            section(&rewritten, b".new").unwrap(),
            Some(&b"new body"[..])
        );
    }
}
