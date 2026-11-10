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
//! its tables byte-swapped (`bald_input_be64`), a 32-bit one widened from its
//! own byte order; see `bald-elf-byteorder` for why.

use anyhow::{Context, Result, anyhow, bail};
use rustc_hash::FxHashMap;

use bald_elf_abi::{Dyn, Ehdr, Phdr, Rela, Shdr, Sym};
use bald_elf_byteorder::{
    ELF32, get32, record_size, swap_gnu_hash, swap_records, swap_verdef, swap_verneed, swap_words,
};
use bald_elf_i386::i386_rel_addend_width;
use bald_elf_loongarch::{
    R_LARCH_TLS_DESC_PCADD_HI20, R_LARCH_TLS_GD_PCADD_HI20, R_LARCH_TLS_IE_PCADD_HI20, R_LARCH_TLS_LD_PCADD_HI20,
};
use bald_elf_sh4::addend_in_place;
use bald_elf_types::{
    DT_RELAENT, DT_RELENT, DT_SYMENT, EI_OSABI, EI_TRANSCODED_MSB, EI_WIDENED_ELF32, ELF_MAGIC, ELFCLASS32, ELFCLASS64,
    ELFDATA2LSB, ELFDATA2MSB, EM_68K, EM_386, EM_ARM, EM_LOONGARCH, EM_PPC, EM_RISCV, EM_SH, ET_DYN, ET_EXEC, ET_REL,
    EV_CURRENT, SHF_COMPRESSED, SHN_LORESERVE, SHN_XINDEX, SHT_CREL, SHT_DYNAMIC, SHT_DYNSYM, SHT_GNU_HASH,
    SHT_GNU_VERDEF, SHT_GNU_VERNEED, SHT_GNU_VERSYM, SHT_GROUP, SHT_HASH, SHT_LLVM_CALL_GRAPH_PROFILE, SHT_NOBITS,
    SHT_REL, SHT_RELA, SHT_SYMTAB, SHT_SYMTAB_SHNDX,
};
use bald_input_be64::{Partial, Section, keeps};
use bald_input_storage::LinkStorage;

/// Whether these bytes are an ELF file the parser cannot read as it stands:
/// a 32-bit one, or a big-endian one. One byte compare each on the path
/// every little-endian 64-bit input takes.
#[inline]
pub fn needs_transcoding(data: &[u8]) -> bool {
    data.len() > 5
        && data[..4] == ELF_MAGIC
        && (data[4] == ELFCLASS32 || data[5] == ELFDATA2MSB || bald_input_ppc64_opd::needs_toc_normalization(data))
}

/// Transcode a file `needs_transcoding` accepted into the little-endian
/// ELFCLASS64 image the parser reads.
pub fn transcode<'link>(storage: &'link LinkStorage, name: &str, data: &'link [u8]) -> Result<&'link [u8]> {
    if data.get(4) == Some(&ELFCLASS32) {
        widen(storage, name, data, false)
    } else if data.get(5) == Some(&ELFDATA2MSB) {
        bald_input_be64::transcode(storage, name, data)
    } else {
        bald_input_ppc64_opd::normalize_native(storage, name, data)
    }
}

/// `transcode`, for scanning an archive member's symbols: the image holds
/// only the tables the scan reads (see `bald_input_be64::summary`).
pub fn transcode_summary<'link>(storage: &'link LinkStorage, name: &str, data: &'link [u8]) -> Result<&'link [u8]> {
    if data.get(4) == Some(&ELFCLASS32) {
        widen(storage, name, data, true)
    } else if data.get(5) == Some(&ELFDATA2MSB) {
        bald_input_be64::summary(storage, name, data)
    } else {
        bald_input_ppc64_opd::normalize_native(storage, name, data)
    }
}

// Always inlined: every table field goes through these, and inside the
// fixed-size record loops the bounds checks and error paths fold away. PGO
// trains on x86-64 only, so left to itself it keeps them out of line for the
// cold big-endian targets.
#[inline(always)]
fn u16_at<const BE: bool>(d: &[u8], o: usize) -> Result<u16> {
    let v = bald_binary_read::read_u16_le(d, o).context("truncated ELF32 record")?;
    Ok(if BE { v.swap_bytes() } else { v })
}
#[inline(always)]
fn u32_at<const BE: bool>(d: &[u8], o: usize) -> Result<u32> {
    let v = bald_binary_read::read_u32_le(d, o).context("truncated ELF32 record")?;
    Ok(if BE { v.swap_bytes() } else { v })
}

/// An SHF_COMPRESSED section's content behind its Elf32_Chdr, inflated;
/// `None` when it does not inflate, which the parser reports in its turn.
fn inflate<const BE: bool>(raw: &[u8]) -> Option<Vec<u8>> {
    let (ch_type, size) = (u32_at::<BE>(raw, 0).ok()?, u32_at::<BE>(raw, 4).ok()?);
    bald_input_decompress::inflate(ch_type, size.into(), raw.get(12..)?).ok()
}

/// Widen a 32-bit ELF file into the 64-bit one bald reads, whole or
/// (`summary`) for an archive member's symbol scan.
fn widen<'link>(storage: &'link LinkStorage, name: &str, data: &'link [u8], summary: bool) -> Result<&'link [u8]> {
    // One instantiation per byte order: the little-endian targets' widening
    // does not test the order per field.
    if data.len() > 5 && data[5] == ELFDATA2MSB {
        widen_in::<true, false>(storage, name, data, summary)
    } else {
        widen_in::<false, false>(storage, name, data, summary)
    }
}

/// `widen`, for one byte order. A big-endian file's tables are read in its
/// order and written little-endian like every other table the parser reads;
/// its section contents keep the target's order (see `bald_input_be64`).
fn widen_in<'link, const BE: bool, const DEDUP: bool>(
    storage: &'link LinkStorage,
    name: &str,
    data: &'link [u8],
    summary: bool,
) -> Result<&'link [u8]> {
    const EHDR32: usize = 52;
    const SHDR32: usize = 40;
    const SYM32: usize = 16;
    if data.len() < EHDR32 {
        bail!("{name}: file too small to be a 32-bit ELF file");
    }
    if data[..4] != ELF_MAGIC || data[4] != ELFCLASS32 {
        bail!("{name}: expected a 32-bit ELF file");
    }
    if data[6] != EV_CURRENT || u32_at::<BE>(data, 20)? != u32::from(EV_CURRENT) {
        bail!("{name}: invalid ELF version");
    }
    if u16_at::<BE>(data, 40)? as usize != EHDR32 {
        bail!("{name}: unexpected ELF32 header size");
    }
    if !BE && data[5] != ELFDATA2LSB {
        return Err(bald_error::unsupported(format!("{name}: unknown ELF byte order {}", data[5])));
    }
    let e_type = u16_at::<BE>(data, 16)?;
    // Objects to link, and shared objects to link AGAINST: the reader for
    // each wants the same tables, and neither wants to know about the width
    // it arrived in.
    if !matches!(e_type, ET_REL | ET_DYN | ET_EXEC) {
        bail!("{name}: unexpected 32-bit ELF type {e_type}");
    }
    let e_machine = u16_at::<BE>(data, 18)?;
    // The 32-bit machines bald links big-endian: m68k, ppc32, and the
    // big-endian forms of ARM, RV32 and SH-4.
    if BE && !matches!(e_machine, EM_68K | EM_PPC | EM_ARM | EM_RISCV | EM_SH | 0) {
        return Err(bald_error::unsupported(format!(
            "{name}: unsupported big-endian 32-bit machine {e_machine} \
             (only m68k, ppc32, ARM, riscv32 and sh4)"
        )));
    }
    if !matches!(e_machine, EM_386 | EM_RISCV | EM_ARM | EM_SH | EM_LOONGARCH | EM_68K | EM_PPC | 0) {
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
    if e_shoff < EHDR32 {
        bail!("{name}: section header table is missing or overlaps the ELF header");
    }
    if e_shentsize != SHDR32 {
        bail!("{name}: unexpected 32-bit section header size {e_shentsize}");
    }
    let shdr = |i: usize| -> Result<[u32; 10]> {
        let Some(o) = i.checked_mul(SHDR32).and_then(|offset| e_shoff.checked_add(offset)) else {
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
        .ok_or_else(|| anyhow!("{name}: section header table is outside the file"))?;
    let headers: Vec<[u32; 10]> = (0..shnum).map(shdr).collect::<Result<_>>()?;
    let content = |h: &[u32; 10]| -> Result<&'link [u8]> {
        if h[1] == SHT_NOBITS || h[5] == 0 {
            return Ok(&[]);
        }
        let (off, size) = (h[4] as usize, h[5] as usize);
        bald_binary_read::slice(data, off, size).ok_or_else(|| anyhow!("{name}: section content is outside the file"))
    };

    // Lay the 64-bit image out: header, then each section's content in the
    // order it already has, then the section header table. Every section's
    // widened size follows from its type and raw size, so the layout is
    // planned first and the image written once, straight into the arena.
    // A shared library's image, and an archive member's for its symbol
    // scan, hold only what their reader looks at (`keeps`); the sections
    // left out are empty.
    let partial = match e_type {
        ET_DYN => Some(Partial::Library),
        ET_REL if summary => Some(Partial::Summary),
        _ => None,
    };
    let names = headers.get(shstrndx).map(content).transpose()?.unwrap_or(&[]);
    let keep = match partial {
        Some(partial) => {
            let sections: Vec<Section> = headers
                .iter()
                .map(|h| Section {
                    sh_type: h[1],
                    sh_link: h[6],
                    lto: names.get(h[0] as usize..).is_some_and(|name| name.starts_with(b".gnu.lto_")),
                })
                .collect();
            keeps(&sections, shstrndx, partial)
        }
        None => vec![true; shnum],
    };
    let mut relro = Vec::new();
    if e_type == ET_DYN {
        let count = u16_at::<BE>(data, 44)? as usize;
        let start = u32_at::<BE>(data, 28)? as usize;
        if count > 0 {
            anyhow::ensure!(u16_at::<BE>(data, 42)? == 32, "{name}: invalid program header entry size");
            let end =
                bald_binary_read::array_end(data, start, count, 32).context("program headers outside the file")?;
            for p in data[start..end].as_chunks::<32>().0 {
                if u32_at::<BE>(p, 0)? == bald_elf_types::PT_GNU_RELRO {
                    relro.push(Phdr {
                        p_type: bald_elf_types::PT_GNU_RELRO,
                        p_flags: u32_at::<BE>(p, 24)?,
                        p_offset: 0,
                        p_vaddr: u64::from(u32_at::<BE>(p, 8)?),
                        p_paddr: 0,
                        p_filesz: 0,
                        p_memsz: u64::from(u32_at::<BE>(p, 20)?),
                        p_align: 1,
                    });
                }
            }
        }
    }
    let mut new_off = vec![0u64; shnum];
    let mut new_size = vec![0u64; shnum];
    let mut new_type = vec![0u32; shnum];
    let mut new_entsize = vec![0u64; shnum];
    let mut len = size_of::<Ehdr>() + relro.len() * size_of::<Phdr>();
    // Compile alias tracking out of ordinary inputs. Only a layout that
    // exceeds the linear image budget is retried with deduplication enabled.
    let mut copies = FxHashMap::default();
    let alias_key = |h: &[u32; 10]| {
        let target = if h[1] == SHT_REL || (h[1] == SHT_RELA && sh_addends) { h[7] } else { 0 };
        (h[4], h[5], h[1], h[2] & SHF_COMPRESSED as u32, target)
    };
    // Disjoint sections expand by at most 3x (REL -> RELA), plus headers
    // and alignment. Bound incompatible overlaps too: unlike aliases,
    // different REL targets can require different addends for the same bytes.
    let limit = data.len().saturating_mul(3).saturating_add(shnum.saturating_mul(72)).saturating_add(len);
    for (i, h) in headers.iter().enumerate() {
        let sh_type = h[1];
        new_type[i] = sh_type;
        // This is an internal parse image, not the final ELF file: its table
        // records need only native alignment, and sh_addralign stays the
        // section's semantic alignment for final layout. Padding to an
        // untrusted sh_addralign would let a tiny object demand gigabytes.
        len = len.next_multiple_of(8);
        new_off[i] = len as u64;
        let raw = if keep[i] { content(h)?.len() } else { 0 };
        let (size, entsize) = match sh_type {
            SHT_SYMTAB | SHT_DYNSYM => {
                if raw % SYM32 != 0 {
                    bail!("{name}: symbol table is not a whole number of entries");
                }
                (raw / SYM32 * size_of::<Sym>(), size_of::<Sym>() as u64)
            }
            // CREL is byte-oriented and identical in both ELF classes.
            SHT_CREL => (raw, 0),
            SHT_REL | SHT_RELA => {
                let stride = if sh_type == SHT_REL { 8 } else { 12 };
                if raw % stride != 0 {
                    bail!("{name}: relocation table is not a whole number of entries");
                }
                if BE && stride == 8 && !arm && raw != 0 {
                    bail!("{name}: big-endian REL relocations are not supported");
                }
                new_type[i] = SHT_RELA;
                (raw / stride * size_of::<Rela>(), size_of::<Rela>() as u64)
            }
            SHT_DYNAMIC => {
                if !raw.is_multiple_of(8) {
                    bail!("{name}: dynamic table is not a whole number of entries");
                }
                (raw / 8 * size_of::<Dyn>(), size_of::<Dyn>() as u64)
            }
            SHT_NOBITS => (0, 0),
            // Group sections and the extended index table are arrays of
            // u32 at either width; everything else has no entry size the
            // linker acts on.
            SHT_GROUP | SHT_SYMTAB_SHNDX => (raw, 4),
            _ => (raw, h[9] as u64),
        };
        new_entsize[i] = entsize;
        new_size[i] = if sh_type == SHT_NOBITS { h[5] as u64 } else { size as u64 };
        if DEDUP && size != 0 {
            let key = alias_key(h);
            if let Some(&offset) = copies.get(&key) {
                new_off[i] = offset;
                continue;
            }
            copies.insert(key, new_off[i]);
        }
        let Some(next) = len.checked_add(size) else {
            if DEDUP {
                bail!("{name}: overlapping sections amplify the ELF32 image");
            }
            return widen_in::<BE, true>(storage, name, data, summary);
        };
        len = next;
    }
    // Planning allocates only section metadata; enforce the image budget
    // once, immediately before reserving any section contents.
    if len > limit {
        if DEDUP {
            bail!("{name}: overlapping sections amplify the ELF32 image");
        }
        return widen_in::<BE, true>(storage, name, data, summary);
    }
    let shoff = len.next_multiple_of(8);
    let total = shoff + shnum * size_of::<Shdr>();
    let out = storage.with_arena(|arena| arena.alloc(total));

    // New copies are laid out monotonically; only aliases point backward.
    let mut copied_end = 0;
    for (i, h) in headers.iter().enumerate() {
        if !keep[i] || h[1] == SHT_NOBITS {
            continue;
        }
        let at = new_off[i] as usize;
        if DEDUP && at < copied_end {
            continue;
        }
        copied_end = at + new_size[i] as usize;
        let raw = content(h)?;
        let dst = &mut out[at..copied_end];
        match h[1] {
            SHT_SYMTAB | SHT_DYNSYM => {
                for (e, d) in raw.as_chunks::<SYM32>().0.iter().zip(dst.as_chunks_mut::<24>().0) {
                    let sym = Sym {
                        st_name: u32_at::<BE>(e, 0)?,
                        st_info: e[12],
                        st_other: e[13],
                        st_shndx: u16_at::<BE>(e, 14)?,
                        st_value: u32_at::<BE>(e, 4)? as u64,
                        st_size: u32_at::<BE>(e, 8)? as u64,
                    };
                    d.copy_from_slice(bytemuck::bytes_of(&sym));
                }
            }
            SHT_REL | SHT_RELA => {
                let stride = if h[1] == SHT_REL { 8 } else { 12 };
                // The section these relocations apply to, whose bytes hold
                // the addends.
                let target_header = headers.get(h[7] as usize);
                let mut target = target_header.map(content).transpose()?.unwrap_or(&[]);
                // A compressed section (-gz) holds its addends in the
                // inflated bytes. RELA's are in the record, except SH-4's.
                let inflated;
                if (stride == 8 || sh_addends)
                    && target_header.is_some_and(|t| {
                        u64::from(t[2]) & SHF_COMPRESSED != 0
                            || names.get(t[0] as usize..).is_some_and(|n| n.starts_with(b".zdebug_"))
                    })
                {
                    inflated = if target_header.is_some_and(|t| u64::from(t[2]) & SHF_COMPRESSED != 0) {
                        inflate::<BE>(target).unwrap_or_default()
                    } else {
                        bald_binary_read::read_u64_be(target, 4)
                            .and_then(|size| bald_input_decompress::inflate(1, size, target.get(12..)?).ok())
                            .unwrap_or_default()
                    };
                    target = &inflated;
                }
                for (e, d) in raw.chunks_exact(stride).zip(dst.as_chunks_mut::<24>().0) {
                    let r_offset = u32_at::<BE>(e, 0)?;
                    let info = u32_at::<BE>(e, 4)?;
                    let (sym, rtype) = (info >> 8, info & 0xff);
                    // REL keeps its addend in the content, in the target's
                    // order and instruction encoding; big-endian REL is
                    // armeb's.
                    let addend = if sh_addends {
                        if addend_in_place(rtype) {
                            let at = r_offset as usize;
                            let word = target.get(at..at.saturating_add(4));
                            word.map_or(0, |b| i64::from(get32::<BE>(b) as i32))
                        } else if rtype == bald_elf_sh4::R_SH_IND12W {
                            // Unlike SH's word relocations, a relaxable branch
                            // carries its target offset in the RELA addend.
                            u32_at::<BE>(e, 8)? as i32 as i64
                        } else {
                            0
                        }
                    } else if stride == 12 {
                        u32_at::<BE>(e, 8)? as i32 as i64
                    } else if arm {
                        // ARM's addend is often an instruction immediate.
                        bald_elf_arm::rel_addend::<BE>(rtype, target, r_offset as usize)
                    } else {
                        // A relocation pointing outside its section reads as
                        // zero; the parser rejects it in its own terms.
                        let at = r_offset as usize;
                        match i386_rel_addend_width(rtype) {
                            Some(1) => target.get(at).map_or(0, |&b| b as i8 as i64),
                            Some(2) => bald_binary_read::read_i16_le(target, at).map_or(0, i64::from),
                            Some(4) => bald_binary_read::read_i32_le(target, at).map_or(0, i64::from),
                            _ => 0,
                        }
                    };
                    let rela = Rela {
                        r_offset: r_offset as u64,
                        r_info: ((sym as u64) << 32) | rtype as u64,
                        r_addend: addend,
                    };
                    d.copy_from_slice(bytemuck::bytes_of(&rela));
                }
            }
            // .dynamic: eight-byte tag/value pairs become sixteen. The two
            // tags whose VALUE is a structure size have to be restated at
            // the width they now describe.
            SHT_DYNAMIC => {
                for (e, d) in raw.as_chunks::<8>().0.iter().zip(dst.as_chunks_mut::<16>().0) {
                    let tag = u32_at::<BE>(e, 0)? as i32 as i64;
                    let mut val = u32_at::<BE>(e, 4)? as u64;
                    if tag == DT_SYMENT {
                        val = size_of::<Sym>() as u64;
                    } else if tag == DT_RELENT || tag == DT_RELAENT {
                        val = size_of::<Rela>() as u64;
                    }
                    let entry = Dyn { d_tag: tag, d_val: val };
                    d.copy_from_slice(bytemuck::bytes_of(&entry));
                }
            }
            sh_type => {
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
    let shoff = shoff as u64;
    let mut ident = [0u8; 16];
    ident[..4].copy_from_slice(&ELF_MAGIC);
    ident[4] = ELFCLASS64;
    ident[5] = ELFDATA2LSB;
    ident[6] = EV_CURRENT;
    ident[EI_OSABI] = data[EI_OSABI];
    ident[EI_WIDENED_ELF32] = ELFCLASS32;
    if BE {
        ident[EI_TRANSCODED_MSB] = ELFDATA2MSB;
    }
    let ehdr = Ehdr {
        e_ident: ident,
        e_type,
        e_machine,
        e_version: 1,
        e_entry: 0,
        e_phoff: if relro.is_empty() { 0 } else { size_of::<Ehdr>() as u64 },
        e_shoff: shoff,
        e_flags,
        e_ehsize: size_of::<Ehdr>() as u16,
        e_phentsize: size_of::<Phdr>() as u16,
        e_phnum: relro.len() as u16,
        e_shentsize: size_of::<Shdr>() as u16,
        e_shnum: if shnum < SHN_LORESERVE as usize { shnum as u16 } else { 0 },
        e_shstrndx: if shstrndx < SHN_LORESERVE as usize { shstrndx as u16 } else { SHN_XINDEX },
    };
    out[..size_of::<Ehdr>()].copy_from_slice(bytemuck::bytes_of(&ehdr));
    out[size_of::<Ehdr>()..size_of::<Ehdr>() + relro.len() * size_of::<Phdr>()]
        .copy_from_slice(bytemuck::cast_slice(&relro));
    // Section 0 carries the overflow counts when the 16-bit fields cannot.
    if shnum >= SHN_LORESERVE as usize {
        let zero = shoff as usize;
        out[zero + 32..zero + 40].copy_from_slice(&(shnum as u64).to_le_bytes());
        out[zero + 40..zero + 44].copy_from_slice(&(shstrndx as u32).to_le_bytes());
    }

    if e_machine == EM_LOONGARCH && e_type == ET_REL && !summary {
        // LLVM's new PCADD TLS fixups leave undefined targets STT_NOTYPE.
        // Restore the type the older TLS fixups set, in this owned parse
        // image only. Ordinary untyped references keep their type checks.
        for h in &headers {
            if h[1] != SHT_RELA {
                continue;
            }
            let Some(table) = headers.get(h[6] as usize).filter(|h| h[1] == SHT_SYMTAB) else {
                continue;
            };
            let base = new_off[h[6] as usize] as usize;
            for record in content(h)?.as_chunks::<12>().0 {
                let info = u32_at::<BE>(record, 4)?;
                if !matches!(
                    info & 255,
                    R_LARCH_TLS_IE_PCADD_HI20
                        | R_LARCH_TLS_LD_PCADD_HI20
                        | R_LARCH_TLS_GD_PCADD_HI20
                        | R_LARCH_TLS_DESC_PCADD_HI20
                ) {
                    continue;
                }
                let index = (info >> 8) as usize;
                if index == 0 || index >= table[5] as usize / SYM32 {
                    continue;
                }
                let symbol = &mut out[base + index * 24..base + (index + 1) * 24];
                if symbol[4] & 15 == bald_elf_types::STT_NOTYPE && symbol[6..8] == [0, 0] {
                    symbol[4] |= bald_elf_types::STT_TLS;
                }
            }
        }
    }
    Ok(out)
}

/// The tables a 32-bit file carries at the width they have in a 64-bit one,
/// which widening copies as they are: in a big-endian file their words
/// still need turning around.
fn swap_verbatim_table(bytes: &mut [u8], sh_type: u32, flags: u32) {
    match sh_type {
        SHT_GROUP | SHT_SYMTAB_SHNDX | SHT_HASH => swap_words(bytes, 4),
        SHT_GNU_VERSYM => swap_words(bytes, 2),
        SHT_GNU_VERDEF => swap_verdef(bytes, true),
        SHT_GNU_VERNEED => swap_verneed(bytes, true),
        SHT_GNU_HASH => swap_gnu_hash(bytes, &ELF32, true),
        SHT_LLVM_CALL_GRAPH_PROFILE => swap_words(bytes, 8),
        _ if u64::from(flags) & SHF_COMPRESSED != 0 => {
            let chdr = record_size(ELF32.chdr).min(bytes.len());
            swap_records(&mut bytes[..chdr], ELF32.chdr);
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn header_with_section_zero() -> Vec<u8> {
        let mut data = vec![0u8; 52 + 40];
        data[..7].copy_from_slice(b"\x7fELF\x01\x01\x01");
        data[20..24].copy_from_slice(&1u32.to_le_bytes());
        data[40..42].copy_from_slice(&52u16.to_le_bytes());
        data[16..18].copy_from_slice(&ET_REL.to_le_bytes());
        data[18..20].copy_from_slice(&EM_386.to_le_bytes());
        data[32..36].copy_from_slice(&(52u32).to_le_bytes());
        data[46..48].copy_from_slice(&(40u16).to_le_bytes());
        data
    }

    #[test]
    fn rejects_huge_extended_section_count_before_allocating() {
        let mut data = header_with_section_zero();
        // e_shnum == 0 selects section zero's sh_size as the real count.
        data[52 + 20..52 + 24].copy_from_slice(&u32::MAX.to_le_bytes());
        let storage = LinkStorage::new();
        let error = widen(&storage, "huge.o", &data, false).unwrap_err().to_string();
        assert!(error.contains("section header table"), "{error}");
    }

    /// A big-endian object with a symbol table and one RELA record: `order`
    /// writes each field, so one builder makes both classes' inputs.
    fn big_endian_object(class32: bool) -> Vec<u8> {
        let (ehdr, shdr, sym, rela) = if class32 { (52, 40, 16, 12) } else { (64, 64, 24, 24) };
        let mut d = vec![0u8; ehdr];
        d[..6].copy_from_slice(&[0x7f, b'E', b'L', b'F', if class32 { 1 } else { 2 }, 2]);
        let put = |d: &mut Vec<u8>, at: usize, width: usize, v: u64| {
            d[at..at + width].copy_from_slice(&v.to_be_bytes()[8 - width..]);
        };
        d[6] = 1;
        put(&mut d, 20, 4, 1);
        put(&mut d, if class32 { 40 } else { 52 }, 2, ehdr as u64);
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
        let header = |d: &mut Vec<u8>, i: usize, ty: u32, off: usize, size: usize, entsize: usize| {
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
                widen(&storage, "be.o", &data, false).unwrap()
            } else {
                bald_input_be64::transcode(&storage, "be.o", &data).unwrap()
            };
            let ehdr: Ehdr = bytemuck::pod_read_unaligned(&image[..64]);
            assert_eq!(ehdr.e_ident[5], ELFDATA2LSB);
            assert_eq!(ehdr.e_ident[EI_TRANSCODED_MSB], ELFDATA2MSB);
            assert_eq!({ ehdr.e_type }, ET_REL);
            let shoff = ehdr.e_shoff as usize;
            let section =
                |i: usize| -> Shdr { bytemuck::pod_read_unaligned(&image[shoff + i * 64..shoff + i * 64 + 64]) };
            let (symtab, relas) = (section(1), section(2));
            let sym: Sym =
                bytemuck::pod_read_unaligned(&image[symtab.sh_offset as usize + 24..symtab.sh_offset as usize + 48]);
            assert_eq!(({ sym.st_name }, sym.st_info, { sym.st_shndx }), (1, 0x12, 1));
            assert_eq!({ sym.st_value }, 0x1234);
            let rela: Rela =
                bytemuck::pod_read_unaligned(&image[relas.sh_offset as usize..relas.sh_offset as usize + 24]);
            assert_eq!({ rela.r_offset }, 8);
            assert_eq!({ rela.r_info }, (1 << 32) | 20);
            assert_eq!({ rela.r_addend }, 2);
        }
    }

    #[test]
    fn large_section_alignment_does_not_expand_transcoded_storage() {
        let mut data = header_with_section_zero();
        data[48..50].copy_from_slice(&(1u16).to_le_bytes());
        // An attacker-controlled alignment must not pad the internal image.
        data[52 + 32..52 + 36].copy_from_slice(&(1u32 << 20).to_le_bytes());

        let storage = LinkStorage::new();
        let widened = widen(&storage, "aligned.o", &data, false).unwrap();
        assert!(widened.len() < 1024, "widened to {} bytes", widened.len());
        let shoff = u64::from_le_bytes(widened[40..48].try_into().unwrap()) as usize;
        let align = u64::from_le_bytes(widened[shoff + 48..shoff + 56].try_into().unwrap());
        assert_eq!(align, 1 << 20, "semantic section alignment was lost");
    }
}
