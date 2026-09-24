//! Read an ELFCLASS32 object by widening it into an ELFCLASS64 one.
//!
//! bald's parser, resolver, garbage collector and layout all speak 64-bit
//! ELF: a section header is 64 bytes, a symbol 24, a relocation 24, and the
//! hot paths cast the mapped file directly into those shapes. Teaching every
//! one of them a second width would put a branch in each, for a target most
//! links never see.
//!
//! So the width is dealt with once, here: a 32-bit input is transcoded into
//! the 64-bit object it would have been, in the arena, before the parser
//! sees it. Section contents are copied verbatim — they are the same bytes at
//! either width — and only the tables change shape.
//!
//! The one real conversion is REL to RELA. i386 stores a relocation's addend
//! in the bytes it will overwrite rather than in the relocation, so widening
//! reads it out of the section content and writes it into the RELA entry.
//! The content keeps its copy, which costs nothing: applying `S + A` writes
//! over exactly those bytes. A `-r` link reverses this and writes REL back
//! out, which is why the content copy has to stay untouched.
//!
//! RV32 and LA32 are RELA already, so their relocations only change width.
//! Their machine numbers are the 64-bit targets', which is why the widened
//! header remembers that it was ELFCLASS32 (`EI_WIDENED_ELF32`).
//!
//! SH-4 is RELA in form, but its objects keep the addend in the relocated
//! word and leave `r_addend` zero; like mold, widening reads the word for the
//! types that carry one and ignores `r_addend` altogether.
//!
//! A big-endian file goes through the same door: a 64-bit one comes out with
//! its tables byte-swapped (`be64`), a 32-bit one widened from its own byte
//! order; see `bald-elf-byteorder` for why.

mod be64;

use anyhow::{Context, Result, bail};

use bald_elf::{
    DT_RELAENT, DT_RELENT, DT_SYMENT, EI_OSABI, EI_WIDENED_ELF32, ELF_MAGIC, ELFCLASS32,
    ELFCLASS64, ELFDATA2LSB, ELFDATA2MSB, EM_386, EM_ARM, EM_LOONGARCH, EM_RISCV, ET_DYN, ET_EXEC,
    ET_REL, EV_CURRENT, SHF_ALLOC, SHF_COMPRESSED, SHN_LORESERVE, SHN_XINDEX, SHT_CREL,
    SHT_DYNAMIC, SHT_DYNSYM, SHT_GNU_HASH, SHT_GNU_VERDEF, SHT_GNU_VERNEED, SHT_GNU_VERSYM,
    SHT_GROUP, SHT_HASH, SHT_LLVM_CALL_GRAPH_PROFILE, SHT_NOBITS, SHT_REL, SHT_RELA, SHT_STRTAB,
    SHT_SYMTAB, SHT_SYMTAB_SHNDX,
};
use bald_elf_abi::{Dyn, Ehdr, Phdr, Rela, Shdr, Sym};
use bald_elf_byteorder::get32;
use bald_elf_i386::i386_rel_addend_width;
use bald_elf_m68k::EM_68K;
use bald_elf_ppc32::EM_PPC;
use bald_elf_sh4::{EM_SH, addend_in_place};
use bald_input_storage::LinkStorage;

/// Whether these bytes are a 32-bit ELF file.
#[inline]
pub fn is_elf32(data: &[u8]) -> bool {
    data.len() > 5 && data[..4] == ELF_MAGIC && data[4] == ELFCLASS32
}

/// Whether these bytes are an ELF file the parser cannot read as it stands:
/// a 32-bit one, or a big-endian one. One byte compare each on the path
/// every little-endian 64-bit input takes.
#[inline]
pub fn needs_transcoding(data: &[u8]) -> bool {
    data.len() > 5 && data[..4] == ELF_MAGIC && (data[4] == ELFCLASS32 || data[5] == ELFDATA2MSB)
}

/// Transcode a file `needs_transcoding` accepted into the little-endian
/// ELFCLASS64 image the parser reads.
pub fn transcode<'link>(
    storage: &'link LinkStorage,
    name: &str,
    data: &'link [u8],
) -> Result<&'link [u8]> {
    if data[4] == ELFCLASS32 {
        widen(storage, name, data)
    } else {
        be64::transcode(storage, name, data)
    }
}

fn u16_at<const BE: bool>(d: &[u8], o: usize) -> Result<u16> {
    let v = bald_binary_read::read_u16_le(d, o).context("truncated ELF32 record")?;
    Ok(if BE { v.swap_bytes() } else { v })
}
fn u32_at<const BE: bool>(d: &[u8], o: usize) -> Result<u32> {
    let v = bald_binary_read::read_u32_le(d, o).context("truncated ELF32 record")?;
    Ok(if BE { v.swap_bytes() } else { v })
}

/// Which section contents a widened image carries. Every section keeps its
/// header either way; one whose content no reader of this image looks at
/// is left empty rather than copied, since widening is a copy of the file.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Keep {
    /// An object to link: everything.
    All,
    /// An archive member being summarized for extraction: its symbol and
    /// string tables (and any GCC LTO symbol table). A member that joins
    /// the link is widened again, whole, when it is parsed.
    Symbols,
    /// A shared library to link against, which is read for its dynamic
    /// symbols, `.dynamic` and version tables alone: its code, data and
    /// debug information would be copied for nothing.
    Dynamic,
}

/// Widen a 32-bit ELF relocatable object into the 64-bit object bald reads.
///
/// A shared library (or executable) widens too, for the tables a link
/// against it reads.
pub fn widen<'link>(
    storage: &'link LinkStorage,
    name: &str,
    data: &'link [u8],
) -> Result<&'link [u8]> {
    widen_keeping(storage, name, data, Keep::All)
}

/// Transcode an archive member for its symbol summary: like `transcode`,
/// but a 32-bit member's section contents other than its symbol and string
/// tables stay behind. Most members of a C library are never extracted, and
/// copying each one's code to read its symbols cost more than the scan.
pub fn transcode_symbols<'link>(
    storage: &'link LinkStorage,
    name: &str,
    data: &'link [u8],
) -> Result<&'link [u8]> {
    if data[4] == ELFCLASS32 {
        widen_keeping(storage, name, data, Keep::Symbols)
    } else {
        be64::transcode(storage, name, data)
    }
}

fn widen_keeping<'link>(
    storage: &'link LinkStorage,
    name: &str,
    data: &'link [u8],
    keep: Keep,
) -> Result<&'link [u8]> {
    // One instantiation per byte order: the little-endian targets' widening
    // does not test the order per field.
    if data.len() > 5 && data[5] == ELFDATA2MSB {
        widen_in::<true>(storage, name, data, keep)
    } else {
        widen_in::<false>(storage, name, data, keep)
    }
}

/// `widen`, for one byte order. A big-endian file's tables are read in its
/// order and written little-endian like every other table the parser reads;
/// its section contents keep the target's order (see `be64`).
fn widen_in<'link, const BE: bool>(
    storage: &'link LinkStorage,
    name: &str,
    data: &'link [u8],
    keep: Keep,
) -> Result<&'link [u8]> {
    const EHDR32: usize = 52;
    const SHDR32: usize = 40;
    const SYM32: usize = 16;
    if data.len() < EHDR32 {
        bail!("{name}: file too small to be a 32-bit ELF file");
    }
    if !BE && data[5] != ELFDATA2LSB {
        return Err(bald_error::unsupported(format!(
            "{name}: unknown ELF byte order {}",
            data[5]
        )));
    }
    let e_type = u16_at::<BE>(data, 16)?;
    // Objects to link, and shared objects to link AGAINST: the reader for
    // each wants the same tables, and neither wants to know about the width
    // it arrived in.
    if !matches!(e_type, ET_REL | ET_DYN | ET_EXEC) {
        bail!("{name}: unexpected 32-bit ELF type {e_type}");
    }
    let keep = if e_type == ET_DYN {
        Keep::Dynamic
    } else {
        keep
    };
    let e_machine = u16_at::<BE>(data, 18)?;
    // The 32-bit machines bald links big-endian: m68k, ppc32, and the
    // big-endian forms of ARM, RV32 and SH-4.
    if BE && !matches!(e_machine, EM_68K | EM_PPC | EM_ARM | EM_RISCV | EM_SH | 0) {
        return Err(bald_error::unsupported(format!(
            "{name}: unsupported big-endian 32-bit machine {e_machine}"
        )));
    }
    if !matches!(
        e_machine,
        EM_386 | EM_RISCV | EM_ARM | EM_SH | EM_LOONGARCH | EM_68K | EM_PPC | 0
    ) {
        return Err(bald_error::unsupported(format!(
            "{name}: unsupported 32-bit machine {e_machine} \
             (only i386, riscv32, ARM, sh4, loongarch32, m68k and ppc32)"
        )));
    }
    let arm = e_machine == EM_ARM;
    // Only an object's relocations are the linker's to apply.
    let sh_addends = e_machine == EM_SH && e_type == ET_REL;
    let e_shoff = u32_at::<BE>(data, 32)? as usize;
    let e_flags = u32_at::<BE>(data, 36)?;
    let e_shentsize = u16_at::<BE>(data, 46)? as usize;
    let mut shnum = u16_at::<BE>(data, 48)? as usize;
    let mut shstrndx = u16_at::<BE>(data, 50)? as usize;
    if e_shoff == 0 {
        bail!("{name}: no section header table");
    }
    if e_shentsize != SHDR32 {
        bail!("{name}: unexpected 32-bit section header size {e_shentsize}");
    }
    let shdr = |i: usize| -> Result<[u32; 10]> {
        let Some(o) = i
            .checked_mul(SHDR32)
            .and_then(|offset| e_shoff.checked_add(offset))
        else {
            bail!("{name}: section header {i} offset overflows");
        };
        if bald_binary_read::range_end(data, o, SHDR32).is_none() {
            bail!("{name}: section header {i} is outside the file or overflows");
        }
        let mut out = [0u32; 10];
        for (k, slot) in out.iter_mut().enumerate() {
            *slot = u32_at::<BE>(data, o + k * 4)?;
        }
        Ok(out)
    };
    // The escape hatches for more than 65,279 sections, same as at 64 bits.
    let first = shdr(0)?;
    if shnum == 0 {
        shnum = first[5] as usize;
    }
    if shstrndx == SHN_XINDEX as usize {
        shstrndx = first[6] as usize;
    }
    // Prove the whole table exists before collecting it. In particular, an
    // extended count comes from untrusted section-zero bytes; handing a huge
    // count directly to `collect` can attempt a correspondingly huge
    // preallocation before the second header reports truncation.
    bald_binary_read::array_end(data, e_shoff, shnum, SHDR32)
        .ok_or_else(|| anyhow::anyhow!("{name}: section header table is outside the file"))?;
    let headers: Vec<[u32; 10]> = (0..shnum).map(shdr).collect::<Result<_>>()?;
    let content = |h: &[u32; 10]| -> Result<&'link [u8]> {
        if h[1] == SHT_NOBITS || h[5] == 0 {
            return Ok(&[]);
        }
        let (off, size) = (h[4] as usize, h[5] as usize);
        bald_binary_read::slice(data, off, size)
            .ok_or_else(|| anyhow::anyhow!("{name}: section content is outside the file"))
    };
    // The section-name table, for the one kind of content a summary keeps
    // by name.
    let shstr = match keep {
        Keep::Symbols => headers
            .get(shstrndx)
            .map(content)
            .transpose()?
            .unwrap_or(&[]),
        Keep::All | Keep::Dynamic => &[],
    };
    let kept = |i: usize, h: &[u32; 10]| match keep {
        Keep::All => true,
        Keep::Symbols => {
            matches!(h[1], SHT_SYMTAB | SHT_STRTAB | SHT_SYMTAB_SHNDX)
                || shstr
                    .get(h[0] as usize..)
                    .is_some_and(|name| name.starts_with(b".gnu.lto_"))
        }
        Keep::Dynamic => match h[1] {
            SHT_DYNSYM | SHT_DYNAMIC | SHT_GNU_VERSYM | SHT_GNU_VERDEF | SHT_GNU_VERNEED
            | SHT_HASH | SHT_GNU_HASH => true,
            // `.dynstr` is allocated; `.strtab` is not.
            SHT_STRTAB => u64::from(h[2]) & SHF_ALLOC != 0 || i == shstrndx,
            _ => false,
        },
    };

    // Lay the 64-bit image out: header, then each section's content in the
    // order it already has, then the section header table. Sizes first, so
    // the image is written once, straight into the arena.
    let mut new_off = vec![0u64; shnum];
    let mut new_size = vec![0u64; shnum];
    let mut new_type = vec![0u32; shnum];
    let mut new_entsize = vec![0u64; shnum];
    let mut kept_content: Vec<&'link [u8]> = vec![&[]; shnum];
    // This is an internal parse image, not the final ELF file. Its table
    // records need native alignment, while sh_addralign remains the
    // section's semantic alignment for final layout. Padding this byte
    // buffer to an untrusted sh_addralign let a tiny ELF32 object demand
    // gigabytes of transient storage before validation reached layout.
    let mut len = size_of::<Ehdr>();
    for (i, h) in headers.iter().enumerate() {
        let sh_type = h[1];
        new_type[i] = sh_type;
        len = len.next_multiple_of(8);
        new_off[i] = len as u64;
        let raw = if kept(i, h) { content(h)? } else { &[] };
        kept_content[i] = raw;
        let (size, entsize) = match sh_type {
            SHT_SYMTAB | SHT_DYNSYM => {
                if raw.len() % SYM32 != 0 {
                    bail!("{name}: symbol table is not a whole number of entries");
                }
                (
                    raw.len() / SYM32 * size_of::<Sym>(),
                    size_of::<Sym>() as u64,
                )
            }
            SHT_CREL => bail!("{name}: ELF32 CREL relocations are not supported"),
            SHT_REL | SHT_RELA => {
                let stride = if sh_type == SHT_REL { 8 } else { 12 };
                if raw.len() % stride != 0 {
                    bail!("{name}: relocation table is not a whole number of entries");
                }
                new_type[i] = SHT_RELA;
                (
                    raw.len() / stride * size_of::<Rela>(),
                    size_of::<Rela>() as u64,
                )
            }
            // .dynamic: eight-byte tag/value pairs become sixteen.
            SHT_DYNAMIC => {
                if !raw.len().is_multiple_of(8) {
                    bail!("{name}: dynamic table is not a whole number of entries");
                }
                (raw.len() / 8 * size_of::<Dyn>(), size_of::<Dyn>() as u64)
            }
            SHT_NOBITS => (0, h[9] as u64),
            // Group sections and the extended index table are arrays of u32
            // at either width; everything else has no entry size the linker
            // acts on.
            SHT_GROUP | SHT_SYMTAB_SHNDX => (raw.len(), 4),
            _ => (raw.len(), h[9] as u64),
        };
        new_entsize[i] = entsize;
        new_size[i] = match sh_type {
            SHT_NOBITS => h[5] as u64,
            _ => size as u64,
        };
        len += size;
    }
    let shoff = len.next_multiple_of(8);
    let total = shoff + shnum * size_of::<Shdr>();
    // Zero-filled, so alignment padding needs no writes.
    let out = storage.with_arena(|arena| arena.alloc(total));

    for (i, h) in headers.iter().enumerate() {
        let raw = kept_content[i];
        let at = new_off[i] as usize;
        let sh_type = h[1];
        match sh_type {
            SHT_SYMTAB | SHT_DYNSYM => {
                let dst = &mut out[at..at + raw.len() / SYM32 * size_of::<Sym>()];
                for (e, slot) in raw
                    .chunks_exact(SYM32)
                    .zip(dst.chunks_exact_mut(size_of::<Sym>()))
                {
                    let sym = Sym {
                        st_name: u32_at::<BE>(e, 0)?,
                        st_info: e[12],
                        st_other: e[13],
                        st_shndx: u16_at::<BE>(e, 14)?,
                        st_value: u32_at::<BE>(e, 4)? as u64,
                        st_size: u32_at::<BE>(e, 8)? as u64,
                    };
                    slot.copy_from_slice(bytemuck::bytes_of(&sym));
                }
            }
            SHT_REL | SHT_RELA => {
                let stride = if sh_type == SHT_REL { 8 } else { 12 };
                // REL keeps its addend in the content, in the target's
                // order and instruction encoding; big-endian REL is armeb's.
                if BE && stride == 8 && !arm && !raw.is_empty() {
                    bail!("{name}: big-endian REL relocations are not supported");
                }
                // The section these relocations apply to, whose bytes hold
                // the addends.
                let target = if raw.is_empty() {
                    &[]
                } else {
                    headers
                        .get(h[7] as usize)
                        .map(content)
                        .transpose()?
                        .unwrap_or(&[])
                };
                let dst = &mut out[at..at + raw.len() / stride * size_of::<Rela>()];
                for (e, slot) in raw
                    .chunks_exact(stride)
                    .zip(dst.chunks_exact_mut(size_of::<Rela>()))
                {
                    let r_offset = u32_at::<BE>(e, 0)?;
                    let info = u32_at::<BE>(e, 4)?;
                    let (sym, rtype) = (info >> 8, info & 0xff);
                    let addend = if sh_addends {
                        if addend_in_place(rtype) {
                            let at = r_offset as usize;
                            let word = target.get(at..at.saturating_add(4));
                            word.map_or(0, |b| i64::from(get32::<BE>(b) as i32))
                        } else {
                            0
                        }
                    } else if stride == 12 {
                        u32_at::<BE>(e, 8)? as i32 as i64
                    } else if arm {
                        // ARM's addend is often an instruction immediate.
                        bald_elf_arm::rel_addend::<BE>(rtype, target, r_offset as usize)
                    } else {
                        i386_rel_addend(rtype, target, r_offset as usize)
                    };
                    let rela = Rela {
                        r_offset: r_offset as u64,
                        r_info: ((sym as u64) << 32) | rtype as u64,
                        r_addend: addend,
                    };
                    slot.copy_from_slice(bytemuck::bytes_of(&rela));
                }
            }
            // The two tags whose VALUE is a structure size have to be
            // restated at the width they now describe.
            SHT_DYNAMIC => {
                let dst = &mut out[at..at + raw.len() / 8 * size_of::<Dyn>()];
                for (e, slot) in raw
                    .chunks_exact(8)
                    .zip(dst.chunks_exact_mut(size_of::<Dyn>()))
                {
                    let tag = u32_at::<BE>(e, 0)? as i32 as i64;
                    let mut val = u32_at::<BE>(e, 4)? as u64;
                    if tag == DT_SYMENT {
                        val = size_of::<Sym>() as u64;
                    } else if tag == DT_RELENT || tag == DT_RELAENT {
                        val = size_of::<Rela>() as u64;
                    }
                    let d = Dyn {
                        d_tag: tag,
                        d_val: val,
                    };
                    slot.copy_from_slice(bytemuck::bytes_of(&d));
                }
            }
            SHT_NOBITS => {}
            _ => {
                let dst = &mut out[at..at + raw.len()];
                dst.copy_from_slice(raw);
                if BE {
                    swap_verbatim_table(dst, sh_type, h[2]);
                }
            }
        }
    }
    for (i, h) in headers.iter().enumerate() {
        let sh = Shdr {
            sh_name: h[0],
            sh_type: new_type[i],
            sh_flags: h[2] as u64,
            sh_addr: h[3] as u64,
            sh_offset: new_off[i],
            sh_size: new_size[i],
            sh_link: h[6],
            sh_info: h[7],
            sh_addralign: h[8] as u64,
            sh_entsize: new_entsize[i],
        };
        let at = shoff + i * size_of::<Shdr>();
        out[at..at + size_of::<Shdr>()].copy_from_slice(bytemuck::bytes_of(&sh));
    }
    let mut ident = [0u8; 16];
    ident[..4].copy_from_slice(&ELF_MAGIC);
    ident[4] = ELFCLASS64;
    ident[5] = ELFDATA2LSB;
    ident[6] = EV_CURRENT;
    ident[EI_OSABI] = data[EI_OSABI];
    ident[EI_WIDENED_ELF32] = ELFCLASS32;
    if BE {
        ident[bald_elf::EI_TRANSCODED_MSB] = ELFDATA2MSB;
    }
    let ehdr = Ehdr {
        e_ident: ident,
        e_type,
        e_machine,
        e_version: 1,
        e_entry: 0,
        e_phoff: 0,
        e_shoff: shoff as u64,
        e_flags,
        e_ehsize: size_of::<Ehdr>() as u16,
        e_phentsize: size_of::<Phdr>() as u16,
        e_phnum: 0,
        e_shentsize: size_of::<Shdr>() as u16,
        e_shnum: if shnum < SHN_LORESERVE as usize {
            shnum as u16
        } else {
            0
        },
        e_shstrndx: if shstrndx < SHN_LORESERVE as usize {
            shstrndx as u16
        } else {
            SHN_XINDEX
        },
    };
    out[..size_of::<Ehdr>()].copy_from_slice(bytemuck::bytes_of(&ehdr));
    // Section 0 carries the overflow counts when the 16-bit fields cannot.
    if shnum >= SHN_LORESERVE as usize {
        out[shoff + 32..shoff + 40].copy_from_slice(&(shnum as u64).to_le_bytes());
        out[shoff + 40..shoff + 44].copy_from_slice(&(shstrndx as u32).to_le_bytes());
    }
    Ok(out)
}

/// An i386 REL addend: the bytes the relocation will overwrite.
fn i386_rel_addend(rtype: u32, target: &[u8], at: usize) -> i64 {
    match i386_rel_addend_width(rtype) {
        None => 0,
        Some(1) => target.get(at).map_or(0, |&b| b as i8 as i64),
        Some(2) => bald_binary_read::read_i16_le(target, at).map_or(0, |value| value as i64),
        Some(4) => bald_binary_read::read_i32_le(target, at).map_or(0, |value| value as i64),
        // A relocation pointing outside its section is malformed; the parser
        // will reject it in its own terms.
        Some(_) => 0,
    }
}

/// The tables a 32-bit file carries at the width they have in a 64-bit one,
/// which widening copies as they are: in a big-endian file their words
/// still need turning around.
fn swap_verbatim_table(bytes: &mut [u8], sh_type: u32, flags: u32) {
    use bald_elf_byteorder::{ELF32, swap_gnu_hash, swap_records, swap_verdef, swap_verneed};
    match sh_type {
        SHT_GROUP | SHT_SYMTAB_SHNDX | SHT_HASH => bald_elf_byteorder::swap_words(bytes, 4),
        SHT_GNU_VERSYM => bald_elf_byteorder::swap_words(bytes, 2),
        SHT_GNU_VERDEF => swap_verdef(bytes, true),
        SHT_GNU_VERNEED => swap_verneed(bytes, true),
        SHT_GNU_HASH => swap_gnu_hash(bytes, &ELF32, true),
        SHT_LLVM_CALL_GRAPH_PROFILE => bald_elf_byteorder::swap_words(bytes, 8),
        _ if u64::from(flags) & SHF_COMPRESSED != 0 => {
            let chdr = bald_elf_byteorder::record_size(ELF32.chdr).min(bytes.len());
            swap_records(&mut bytes[..chdr], ELF32.chdr);
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_huge_extended_section_count_before_allocating() {
        let mut data = vec![0u8; 52 + 40];
        data[..6].copy_from_slice(b"\x7fELF\x01\x01");
        data[16..18].copy_from_slice(&ET_REL.to_le_bytes());
        data[18..20].copy_from_slice(&EM_386.to_le_bytes());
        data[32..36].copy_from_slice(&(52u32).to_le_bytes());
        data[46..48].copy_from_slice(&(40u16).to_le_bytes());
        // e_shnum == 0 selects section zero's sh_size as the real count.
        data[52 + 20..52 + 24].copy_from_slice(&u32::MAX.to_le_bytes());
        let storage = LinkStorage::new();
        let error = widen(&storage, "huge.o", &data).unwrap_err().to_string();
        assert!(error.contains("section header table"), "{error}");
    }

    /// A big-endian object with a symbol table and one RELA record: `order`
    /// writes each field, so one builder makes both classes' inputs.
    fn big_endian_object(class32: bool) -> Vec<u8> {
        let (ehdr, shdr, sym, rela) = if class32 {
            (52, 40, 16, 12)
        } else {
            (64, 64, 24, 24)
        };
        let mut d = vec![0u8; ehdr];
        d[..6].copy_from_slice(&[0x7f, b'E', b'L', b'F', if class32 { 1 } else { 2 }, 2]);
        let put = |d: &mut Vec<u8>, at: usize, width: usize, v: u64| {
            d[at..at + width].copy_from_slice(&v.to_be_bytes()[8 - width..]);
        };
        let word = if class32 { 4 } else { 8 };
        put(&mut d, 16, 2, u64::from(ET_REL));
        // Symbol table: null + one symbol; relocation table: one record.
        let symtab = d.len();
        d.resize(symtab + 2 * sym, 0);
        let s1 = symtab + sym;
        put(&mut d, s1, 4, 1); // st_name
        if class32 {
            put(&mut d, s1 + 4, 4, 0x1234); // st_value
            d[s1 + 12] = 0x12; // st_info: global func
            put(&mut d, s1 + 14, 2, 1);
        } else {
            d[s1 + 4] = 0x12;
            put(&mut d, s1 + 6, 2, 1);
            put(&mut d, s1 + 8, 8, 0x1234);
        }
        let relas = d.len();
        d.resize(relas + rela, 0);
        put(&mut d, relas, word, 8);
        if class32 {
            put(&mut d, relas + 4, 4, (1 << 8) | 20);
            put(&mut d, relas + 8, 4, 2);
        } else {
            put(&mut d, relas + 8, 8, (1 << 32) | 20);
            put(&mut d, relas + 16, 8, 2);
        }
        let shoff = d.len();
        d.resize(shoff + 3 * shdr, 0);
        let header =
            |d: &mut Vec<u8>, i: usize, ty: u32, off: usize, size: usize, entsize: usize| {
                let h = shoff + i * shdr;
                put(d, h + 4, 4, u64::from(ty));
                let fields = if class32 { [16, 20, 36] } else { [24, 32, 56] };
                put(d, h + fields[0], word, off as u64);
                put(d, h + fields[1], word, size as u64);
                put(d, h + fields[2], word, entsize as u64);
            };
        header(&mut d, 1, SHT_SYMTAB, symtab, 2 * sym, sym);
        header(&mut d, 2, SHT_RELA, relas, rela, rela);
        let (shoff_at, shentsize_at) = if class32 { (32, 46) } else { (40, 58) };
        put(&mut d, shoff_at, word, shoff as u64);
        put(&mut d, shentsize_at, 2, shdr as u64);
        put(&mut d, shentsize_at + 2, 2, 3);
        d
    }

    #[test]
    fn big_endian_tables_arrive_little_endian_in_both_classes() {
        for class32 in [false, true] {
            let data = big_endian_object(class32);
            let storage = LinkStorage::new();
            let image = if class32 {
                widen(&storage, "be.o", &data).unwrap()
            } else {
                be64::transcode(&storage, "be.o", &data).unwrap()
            };
            let ehdr: Ehdr = bytemuck::pod_read_unaligned(&image[..64]);
            assert_eq!(ehdr.e_ident[5], ELFDATA2LSB);
            assert_eq!(ehdr.e_ident[bald_elf::EI_TRANSCODED_MSB], ELFDATA2MSB);
            assert_eq!({ ehdr.e_type }, ET_REL);
            let shoff = ehdr.e_shoff as usize;
            let section = |i: usize| -> Shdr {
                bytemuck::pod_read_unaligned(&image[shoff + i * 64..shoff + i * 64 + 64])
            };
            let (symtab, relas) = (section(1), section(2));
            let sym: Sym = bytemuck::pod_read_unaligned(
                &image[symtab.sh_offset as usize + 24..symtab.sh_offset as usize + 48],
            );
            assert_eq!(
                ({ sym.st_name }, sym.st_info, { sym.st_shndx }),
                (1, 0x12, 1)
            );
            assert_eq!({ sym.st_value }, 0x1234);
            let rela: Rela = bytemuck::pod_read_unaligned(
                &image[relas.sh_offset as usize..relas.sh_offset as usize + 24],
            );
            assert_eq!({ rela.r_offset }, 8);
            assert_eq!({ rela.r_info }, (1 << 32) | 20);
            assert_eq!({ rela.r_addend }, 2);
        }
    }

    #[test]
    fn large_section_alignment_does_not_expand_transcoded_storage() {
        let mut data = vec![0u8; 52 + 40];
        data[..6].copy_from_slice(b"\x7fELF\x01\x01");
        data[16..18].copy_from_slice(&ET_REL.to_le_bytes());
        data[18..20].copy_from_slice(&EM_386.to_le_bytes());
        data[32..36].copy_from_slice(&(52u32).to_le_bytes());
        data[46..48].copy_from_slice(&(40u16).to_le_bytes());
        data[48..50].copy_from_slice(&(1u16).to_le_bytes());
        // Even an empty section used to pad the internal image out to this
        // attacker-controlled alignment. Larger values could exhaust memory.
        data[52 + 32..52 + 36].copy_from_slice(&(1u32 << 20).to_le_bytes());

        let storage = LinkStorage::new();
        let widened = widen(&storage, "aligned.o", &data).unwrap();
        assert!(widened.len() < 1024, "widened to {} bytes", widened.len());
        let shoff = u64::from_le_bytes(widened[40..48].try_into().unwrap()) as usize;
        let align = u64::from_le_bytes(widened[shoff + 48..shoff + 56].try_into().unwrap());
        assert_eq!(align, 1 << 20, "semantic section alignment was lost");
    }
}
