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

use anyhow::{Context, Result, bail};

use bald_elf::{
    DT_RELAENT, DT_RELENT, DT_SYMENT, EI_OSABI, EI_WIDENED_ELF32, ELF_MAGIC, ELFCLASS32,
    ELFCLASS64, ELFDATA2LSB, EM_386, EM_ARM, EM_LOONGARCH, EM_RISCV, ET_DYN, ET_EXEC, ET_REL,
    EV_CURRENT, SHN_LORESERVE, SHN_XINDEX, SHT_CREL, SHT_DYNAMIC, SHT_DYNSYM, SHT_GROUP,
    SHT_NOBITS, SHT_REL, SHT_RELA, SHT_SYMTAB, SHT_SYMTAB_SHNDX, i386_rel_addend_width,
};
use bald_elf_abi::{Dyn, Ehdr, Phdr, Rela, Shdr, Sym};
use bald_elf_sh4::{EM_SH, addend_in_place};
use bald_input_storage::LinkStorage;

/// Whether these bytes are a 32-bit ELF file.
#[inline]
pub fn is_elf32(data: &[u8]) -> bool {
    data.len() > 5 && data[..4] == ELF_MAGIC && data[4] == ELFCLASS32
}

fn u16_at(d: &[u8], o: usize) -> Result<u16> {
    bald_binary_read::read_u16_le(d, o).context("truncated ELF32 record")
}
fn u32_at(d: &[u8], o: usize) -> Result<u32> {
    bald_binary_read::read_u32_le(d, o).context("truncated ELF32 record")
}

/// Widen a 32-bit ELF relocatable object into the 64-bit object bald reads.
///
/// Only ET_REL is handled: a 32-bit shared library or executable on the link
/// line would be an input bald cannot use anyway.
pub fn widen<'link>(
    storage: &'link LinkStorage,
    name: &str,
    data: &'link [u8],
) -> Result<&'link [u8]> {
    const EHDR32: usize = 52;
    const SHDR32: usize = 40;
    const SYM32: usize = 16;
    if data.len() < EHDR32 {
        bail!("{name}: file too small to be a 32-bit ELF file");
    }
    if data[5] != ELFDATA2LSB {
        return Err(bald_error::unsupported(format!(
            "{name}: only little-endian ELF is supported"
        )));
    }
    let e_type = u16_at(data, 16)?;
    // Objects to link, and shared objects to link AGAINST: the reader for
    // each wants the same tables, and neither wants to know about the width
    // it arrived in.
    if !matches!(e_type, ET_REL | ET_DYN | ET_EXEC) {
        bail!("{name}: unexpected 32-bit ELF type {e_type}");
    }
    let e_machine = u16_at(data, 18)?;
    if !matches!(
        e_machine,
        EM_386 | EM_RISCV | EM_ARM | EM_SH | EM_LOONGARCH | 0
    ) {
        return Err(bald_error::unsupported(format!(
            "{name}: unsupported 32-bit machine {e_machine} \
             (only i386, riscv32, ARM, sh4 and loongarch32)"
        )));
    }
    let arm = e_machine == EM_ARM;
    // Only an object's relocations are the linker's to apply.
    let sh_addends = e_machine == EM_SH && e_type == ET_REL;
    let e_shoff = u32_at(data, 32)? as usize;
    let e_flags = u32_at(data, 36)?;
    let e_shentsize = u16_at(data, 46)? as usize;
    let mut shnum = u16_at(data, 48)? as usize;
    let mut shstrndx = u16_at(data, 50)? as usize;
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
            *slot = u32_at(data, o + k * 4)?;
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

    // Lay the 64-bit image out: header, then each section's content in the
    // order it already has, then the section header table.
    let mut out: Vec<u8> = Vec::with_capacity(data.len() * 2 + 1024);
    out.resize(size_of::<Ehdr>(), 0);
    let mut new_off = vec![0u64; shnum];
    let mut new_size = vec![0u64; shnum];
    let mut new_type = vec![0u32; shnum];
    let mut new_entsize = vec![0u64; shnum];
    for (i, h) in headers.iter().enumerate() {
        let (sh_type, sh_info) = (h[1], h[7]);
        new_type[i] = sh_type;
        // This is an internal parse image, not the final ELF file. Its table
        // records need native alignment, while sh_addralign remains the
        // section's semantic alignment for final layout. Padding this byte
        // buffer to an untrusted sh_addralign let a tiny ELF32 object demand
        // gigabytes of transient storage before validation reached layout.
        let align = 8u64;
        let pad = (align - (out.len() as u64 % align)) % align;
        out.resize(out.len() + pad as usize, 0);
        new_off[i] = out.len() as u64;
        match sh_type {
            SHT_SYMTAB | SHT_DYNSYM => {
                let raw = content(h)?;
                if raw.len() % SYM32 != 0 {
                    bail!("{name}: symbol table is not a whole number of entries");
                }
                for e in raw.chunks_exact(SYM32) {
                    let sym = Sym {
                        st_name: u32_at(e, 0)?,
                        st_info: e[12],
                        st_other: e[13],
                        st_shndx: u16_at(e, 14)?,
                        st_value: u32_at(e, 4)? as u64,
                        st_size: u32_at(e, 8)? as u64,
                    };
                    out.extend_from_slice(bytemuck::bytes_of(&sym));
                }
                new_entsize[i] = size_of::<Sym>() as u64;
            }
            SHT_CREL => bail!("{name}: ELF32 CREL relocations are not supported"),
            SHT_REL | SHT_RELA => {
                let raw = content(h)?;
                let stride = if sh_type == SHT_REL { 8 } else { 12 };
                if raw.len() % stride != 0 {
                    bail!("{name}: relocation table is not a whole number of entries");
                }
                // The section these relocations apply to, whose bytes hold
                // the addends.
                let target = headers
                    .get(sh_info as usize)
                    .map(content)
                    .transpose()?
                    .unwrap_or(&[]);
                for e in raw.chunks_exact(stride) {
                    let r_offset = u32_at(e, 0)?;
                    let info = u32_at(e, 4)?;
                    let (sym, rtype) = (info >> 8, info & 0xff);
                    let addend = if sh_addends {
                        if addend_in_place(rtype) {
                            bald_binary_read::read_i32_le(target, r_offset as usize)
                                .map_or(0, i64::from)
                        } else {
                            0
                        }
                    } else if stride == 12 {
                        u32_at(e, 8)? as i32 as i64
                    } else if arm {
                        // ARM's addend is often an instruction immediate.
                        bald_elf_arm::rel_addend(rtype, target, r_offset as usize)
                    } else {
                        match i386_rel_addend_width(rtype) {
                            None => 0,
                            Some(w) => {
                                let at = r_offset as usize;
                                match w {
                                    1 => target.get(at).map_or(0, |&b| b as i8 as i64),
                                    2 => bald_binary_read::read_i16_le(target, at)
                                        .map_or(0, |value| value as i64),
                                    4 => bald_binary_read::read_i32_le(target, at)
                                        .map_or(0, |value| value as i64),
                                    // A relocation pointing outside its
                                    // section is malformed; the parser will
                                    // reject it in its own terms.
                                    _ => 0,
                                }
                            }
                        }
                    };
                    let rela = Rela {
                        r_offset: r_offset as u64,
                        r_info: ((sym as u64) << 32) | rtype as u64,
                        r_addend: addend,
                    };
                    out.extend_from_slice(bytemuck::bytes_of(&rela));
                }
                new_type[i] = SHT_RELA;
                new_entsize[i] = size_of::<Rela>() as u64;
            }
            // .dynamic: eight-byte tag/value pairs become sixteen. The two
            // tags whose VALUE is a structure size have to be restated at
            // the width they now describe.
            SHT_DYNAMIC => {
                let raw = content(h)?;
                if !raw.len().is_multiple_of(8) {
                    bail!("{name}: dynamic table is not a whole number of entries");
                }
                for e in raw.chunks_exact(8) {
                    let tag = u32_at(e, 0)? as i32 as i64;
                    let mut val = u32_at(e, 4)? as u64;
                    if tag == DT_SYMENT {
                        val = size_of::<Sym>() as u64;
                    } else if tag == DT_RELENT || tag == DT_RELAENT {
                        val = size_of::<Rela>() as u64;
                    }
                    let d = Dyn {
                        d_tag: tag,
                        d_val: val,
                    };
                    out.extend_from_slice(bytemuck::bytes_of(&d));
                }
                new_entsize[i] = size_of::<Dyn>() as u64;
            }
            SHT_NOBITS => {
                new_off[i] = out.len() as u64;
            }
            _ => {
                out.extend_from_slice(content(h)?);
                // Group sections and the extended index table are arrays of
                // u32 at either width; everything else has no entry size the
                // linker acts on.
                new_entsize[i] = match sh_type {
                    SHT_GROUP | SHT_SYMTAB_SHNDX => 4,
                    _ => h[9] as u64,
                };
            }
        }
        new_size[i] = match sh_type {
            SHT_NOBITS => h[5] as u64,
            _ => out.len() as u64 - new_off[i],
        };
    }
    let pad = (8 - (out.len() % 8)) % 8;
    out.resize(out.len() + pad, 0);
    let shoff = out.len() as u64;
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
        out.extend_from_slice(bytemuck::bytes_of(&sh));
    }
    let mut ident = [0u8; 16];
    ident[..4].copy_from_slice(&ELF_MAGIC);
    ident[4] = ELFCLASS64;
    ident[5] = ELFDATA2LSB;
    ident[6] = EV_CURRENT;
    ident[EI_OSABI] = data[EI_OSABI];
    ident[EI_WIDENED_ELF32] = ELFCLASS32;
    let ehdr = Ehdr {
        e_ident: ident,
        e_type,
        e_machine,
        e_version: 1,
        e_entry: 0,
        e_phoff: 0,
        e_shoff: shoff,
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
        let zero = shoff as usize;
        out[zero + 32..zero + 40].copy_from_slice(&(shnum as u64).to_le_bytes());
        out[zero + 40..zero + 44].copy_from_slice(&(shstrndx as u32).to_le_bytes());
    }

    // Into the arena, where it lives as long as the mapped inputs do.
    Ok(storage.with_arena(|arena| arena.aligned_copy(&out)))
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
