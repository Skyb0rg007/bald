//! ELF header emission and shape-preserving output patching.

use anyhow::{Context, Result};
use rayon::prelude::*;

use bald_elf::{
    Arch, EI_OSABI, ELF_MAGIC, ELFCLASS64, ELFDATA2LSB, ELFOSABI_GNU, ET_EXEC, EV_CURRENT, PF_R,
    PF_W, PF_X, PT_DYNAMIC, PT_GNU_EH_FRAME, PT_GNU_PROPERTY, PT_GNU_RELRO, PT_GNU_STACK,
    PT_INTERP, PT_LOAD, PT_NOTE, PT_NULL, PT_PHDR, PT_TLS, SHN_LORESERVE, SHN_XINDEX,
};
use bald_elf_abi::{Ehdr, Ehdr32, Phdr, Phdr32};
use bald_layout_merge_types::{OutputSection, OutputSectionId};
use bald_layout_types::{Segment, TlsInfo, ehdr_size, phdr_size, shdr_size};
use bald_output_patch_validate::{patched_exec_ranges, validate_patch_plan};

#[derive(Clone, Copy)]
pub struct DynamicHeaderSections {
    pub interp: Option<OutputSectionId>,
    pub dynamic: OutputSectionId,
}

#[derive(Clone, Copy)]
pub struct RelroSegment {
    pub offset: u64,
    pub addr: u64,
    pub size: u64,
}

#[derive(Clone, Copy)]
pub struct ElfHeaderLayout<'a> {
    pub arch: Arch,
    pub gnu_osabi: bool,
    pub pie: bool,
    pub entry_addr: u64,
    pub e_flags: u32,
    pub phnum: u64,
    pub spare_program_headers: u64,
    pub script_phdrs: Option<&'a [Phdr]>,
    pub dynamic: Option<DynamicHeaderSections>,
    pub base: u64,
    pub outsecs: &'a [OutputSection],
    pub segments: &'a [Segment],
    pub load_align: u64,
    pub relro: Option<RelroSegment>,
    pub gnu_property_sec: Option<OutputSectionId>,
    pub note_segments: &'a [(u64, u64, u64, u64)],
    pub eh_hdr_sec: Option<OutputSectionId>,
    pub tls: Option<TlsInfo>,
    pub stack_exec: bool,
    pub stack_size: u64,
}

pub fn write_elf_headers(
    out: &mut [u8],
    layout: ElfHeaderLayout<'_>,
    shoff: u64,
    shnum: u64,
) -> Result<()> {
    // Everything below is built as 64-bit ELF and narrowed on the way out,
    // so there is one description of the image and one place where its class
    // is decided.
    let arch = layout.arch;
    let (ehdr_len, phdr_len) = (ehdr_size(arch), phdr_size(arch));
    let phnum = u16::try_from(layout.phnum).context("too many ELF program headers")?;
    let (header_shnum, header_shstrndx) = encoded_section_counts(shnum)?;
    if (shnum == 0) != (shoff == 0) {
        anyhow::bail!("internal error: section-header offset and count disagree");
    }
    let mut ident = [0u8; 16];
    ident[..4].copy_from_slice(&ELF_MAGIC);
    ident[4] = ELFCLASS64;
    ident[5] = ELFDATA2LSB;
    ident[6] = EV_CURRENT;
    if layout.gnu_osabi {
        ident[EI_OSABI] = ELFOSABI_GNU;
    }
    let ehdr = Ehdr {
        e_ident: ident,
        // PIE executables are ET_DYN so the loader relocates them (and ASLR
        // applies); non-PIE stays ET_EXEC.
        e_type: if layout.pie { 3 } else { ET_EXEC },
        e_machine: layout.arch.e_machine(),
        e_version: 1,
        e_entry: layout.entry_addr,
        e_phoff: if phnum == 0 { 0 } else { ehdr_len },
        e_shoff: shoff,
        e_flags: layout.e_flags,
        e_ehsize: u16::try_from(ehdr_len).context("ELF header size exceeds u16")?,
        e_phentsize: if phnum == 0 {
            0
        } else {
            u16::try_from(phdr_len).context("program-header size exceeds u16")?
        },
        e_phnum: phnum,
        // With no section header table there is nothing to describe: the
        // entry size and the name-table index are zero too, as ld leaves
        // them under -z nosectionheader.
        e_shentsize: if shnum == 0 {
            0
        } else {
            u16::try_from(shdr_size(arch)).context("section-header size exceeds u16")?
        },
        e_shnum: header_shnum,
        e_shstrndx: header_shstrndx,
    };

    // A script's PHDRS command replaces the whole table: it named the
    // segments, their types, their order and what goes in them.
    if let Some(script) = layout.script_phdrs {
        return write_headers(out, arch, &ehdr, layout.phnum, script);
    }
    // PT_PHDR and PT_INTERP must precede the LOADs.
    let mut phdrs: Vec<Phdr> = Vec::with_capacity(
        usize::try_from(layout.phnum).context("program-header count exceeds address space")?,
    );
    if let Some(dynamic) = layout.dynamic {
        let table_size = layout
            .phnum
            .checked_mul(phdr_len)
            .context("program-header table size overflows")?;
        let table_addr = layout
            .base
            .checked_add(ehdr_len)
            .context("program-header address overflows")?;
        phdrs.push(Phdr {
            p_type: PT_PHDR,
            p_flags: PF_R,
            p_offset: ehdr_len,
            p_vaddr: table_addr,
            p_paddr: table_addr,
            p_filesz: table_size,
            p_memsz: table_size,
            p_align: arch.word_size(),
        });
        if let Some(is) = dynamic.interp {
            let interp = layout
                .outsecs
                .get(is.index())
                .context("internal error: missing interpreter output section")?;
            phdrs.push(Phdr {
                p_type: PT_INTERP,
                p_flags: PF_R,
                p_offset: interp.offset,
                p_vaddr: interp.addr,
                p_paddr: interp.addr,
                p_filesz: interp.size,
                p_memsz: interp.size,
                p_align: 1,
            });
        }
    }
    phdrs.extend(layout.segments.iter().map(|seg| Phdr {
        p_type: PT_LOAD,
        p_flags: seg.flags,
        p_offset: seg.offset,
        p_vaddr: seg.vaddr,
        // Only a script's AT separates the two: firmware runs .data from RAM
        // and is flashed with it sitting in ROM.
        p_paddr: seg.paddr,
        p_filesz: seg.filesz,
        p_memsz: seg.memsz,
        // 1 under -N/-n: nothing in the image is page-separated, and saying
        // otherwise would claim an alignment the file does not have.
        p_align: layout.load_align,
    }));
    if let Some(relro) = layout.relro {
        phdrs.push(Phdr {
            p_type: PT_GNU_RELRO,
            p_flags: PF_R,
            p_offset: relro.offset,
            p_vaddr: relro.addr,
            p_paddr: relro.addr,
            p_filesz: relro.size,
            p_memsz: relro.size,
            p_align: 1,
        });
    }
    if let Some(dynamic) = layout.dynamic {
        let dynsec = layout
            .outsecs
            .get(dynamic.dynamic.index())
            .context("internal error: missing dynamic output section")?;
        phdrs.push(Phdr {
            p_type: PT_DYNAMIC,
            p_flags: PF_R | PF_W,
            p_offset: dynsec.offset,
            p_vaddr: dynsec.addr,
            p_paddr: dynsec.addr,
            p_filesz: dynsec.size,
            p_memsz: dynsec.size,
            p_align: 8,
        });
    }
    if let Some(gp) = layout.gnu_property_sec {
        let note = layout
            .outsecs
            .get(gp.index())
            .context("internal error: missing GNU property output section")?;
        phdrs.push(Phdr {
            p_type: PT_GNU_PROPERTY,
            p_flags: PF_R,
            p_offset: note.offset,
            p_vaddr: note.addr,
            p_paddr: note.addr,
            p_filesz: note.size,
            p_memsz: note.size,
            p_align: 8,
        });
    }
    for &(offset, addr, size, align) in layout.note_segments {
        phdrs.push(Phdr {
            p_type: PT_NOTE,
            p_flags: PF_R,
            p_offset: offset,
            p_vaddr: addr,
            p_paddr: addr,
            p_filesz: size,
            p_memsz: size,
            p_align: align,
        });
    }
    if let Some(hdr_sec) = layout.eh_hdr_sec {
        let hdr = layout
            .outsecs
            .get(hdr_sec.index())
            .context("internal error: missing EH-frame header output section")?;
        phdrs.push(Phdr {
            p_type: PT_GNU_EH_FRAME,
            p_flags: PF_R,
            p_offset: hdr.offset,
            p_vaddr: hdr.addr,
            p_paddr: hdr.addr,
            p_filesz: hdr.size,
            p_memsz: hdr.size,
            p_align: 4,
        });
    }
    if let Some(tls) = layout.tls {
        phdrs.push(Phdr {
            p_type: PT_TLS,
            p_flags: PF_R,
            p_offset: tls.offset,
            p_vaddr: tls.vaddr,
            p_paddr: tls.vaddr,
            p_filesz: tls.filesz,
            p_memsz: tls.memsz,
            p_align: tls.align,
        });
    }
    phdrs.push(Phdr {
        p_type: PT_GNU_STACK,
        p_flags: PF_R | PF_W | if layout.stack_exec { PF_X } else { 0 },
        p_offset: 0,
        p_vaddr: 0,
        p_paddr: 0,
        p_filesz: 0,
        // `-z stack-size=N` asks the loader for a stack of N bytes, and this
        // header field is the whole of how that is said.
        p_memsz: layout.stack_size,
        p_align: 0,
    });
    let real_phnum = layout
        .phnum
        .checked_sub(layout.spare_program_headers)
        .context("spare program-header count exceeds total count")?;
    if u64::try_from(phdrs.len()).context("program-header count exceeds u64")? != real_phnum {
        anyhow::bail!("internal error: planned and emitted real program-header counts differ");
    }
    for _ in 0..layout.spare_program_headers {
        phdrs.push(Phdr {
            p_type: PT_NULL,
            p_flags: 0,
            p_offset: 0,
            p_vaddr: 0,
            p_paddr: 0,
            p_filesz: 0,
            p_memsz: 0,
            p_align: 0,
        });
    }
    write_headers(out, arch, &ehdr, layout.phnum, &phdrs)
}

fn encoded_section_counts(shnum: u64) -> Result<(u16, u16)> {
    if shnum == 0 {
        return Ok((0, 0));
    }
    let shstrndx = shnum - 1;
    u32::try_from(shnum).context("too many ELF section headers")?;
    let header_shnum = if shnum >= u64::from(SHN_LORESERVE) {
        0
    } else {
        u16::try_from(shnum).context("ELF section count exceeds u16")?
    };
    let header_shstrndx = if shstrndx >= u64::from(SHN_LORESERVE) {
        SHN_XINDEX
    } else {
        u16::try_from(shstrndx).context("section-name table index exceeds u16")?
    };
    Ok((header_shnum, header_shstrndx))
}

/// Narrow both header tables and validate their one contiguous output range
/// before mutating the output image.
fn write_headers(
    out: &mut [u8],
    arch: Arch,
    ehdr: &Ehdr,
    expected_phnum: u64,
    phdrs: &[Phdr],
) -> Result<()> {
    if u64::try_from(phdrs.len()).context("program-header count exceeds u64")? != expected_phnum {
        anyhow::bail!("internal error: planned and emitted program-header counts differ");
    }
    let narrowed_ehdr: Ehdr32;
    let ehdr_bytes: &[u8] = if arch.is_32bit() {
        narrowed_ehdr = Ehdr32::try_from(ehdr)?;
        bytemuck::bytes_of(&narrowed_ehdr)
    } else {
        bytemuck::bytes_of(ehdr)
    };
    let narrowed_phdrs: Vec<Phdr32>;
    let phdr_bytes: &[u8] = if arch.is_32bit() {
        narrowed_phdrs = phdrs
            .iter()
            .map(Phdr32::try_from)
            .collect::<std::result::Result<_, _>>()?;
        bytemuck::cast_slice(&narrowed_phdrs)
    } else {
        bytemuck::cast_slice(phdrs)
    };
    let header_len =
        usize::try_from(ehdr_size(arch)).context("ELF header exceeds address space")?;
    if ehdr_bytes.len() != header_len {
        anyhow::bail!("internal error: ELF header width does not match its class");
    }
    let end = header_len
        .checked_add(phdr_bytes.len())
        .context("ELF header-table range overflows")?;
    let destination = out
        .get_mut(..end)
        .context("ELF header tables exceed the output image")?;
    let (ehdr_out, phdr_out) = destination.split_at_mut(header_len);
    ehdr_out.copy_from_slice(ehdr_bytes);
    phdr_out.copy_from_slice(phdr_bytes);
    Ok(())
}

/// Incremental stage 2: apply a shape-preserving patch to the existing
/// output (see bald_input_cache's fingerprint section). For each drifted
/// section: save the previously APPLIED bytes over every relocation
/// window, copy the new input bytes into the section's recorded slot, and
/// restore the windows — with the link-visible state byte-identical, the
/// window bytes a full relink would produce are exactly the ones already
/// there. A content-hash build-id is then recomputed over the whole file
/// with the descriptor zeroed, replicating the full link's hash-then-write
/// order.
pub fn patch_output(
    path: &std::path::Path,
    plan: &bald_input_cache_patch::PatchPlan,
    output_transaction: &bald_output_io::OutputTransaction,
) -> Result<()> {
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .with_context(|| format!("cannot reopen output file {} to patch it", path.display()))?;
    let mut map = unsafe { memmap2::MmapMut::map_mut(&file)? };
    // Slack left behind by a section that shrank is filled the way a
    // from-scratch link fills it — no-ops inside executable sections, zero
    // elsewhere — or a patched output would stop matching the link it is
    // supposed to be identical to. The output's own section headers say
    // which ranges are executable.
    let (arch, exec_ranges) = patched_exec_ranges(&map)?;
    let build_id_range = validate_patch_plan(&map, plan)?;
    // Validation failure falls back to a full link without touching the old
    // output. Record ownership only once this path is committed to mutation.
    output_transaction.track_opened(path, &file)?;
    let refill = |map: &mut [u8], from: usize, to: usize| {
        if to <= from {
            return;
        }
        if exec_ranges.iter().any(|&(a, b)| from >= a && to <= b) {
            bald_elf::code_fill(arch, &mut map[from..to]);
        } else {
            map[from..to].fill(0);
        }
    };
    use bald_input_cache_patch::PatchMode;
    for pf in &plan.files {
        for sec in &pf.secs {
            match &sec.mode {
                PatchMode::Window { windows, zero_to } => {
                    let Some(off) = sec
                        .out_off
                        .map(|offset| usize::try_from(offset).expect("prevalidated patch offset"))
                    else {
                        continue; // drift in a section the output does not contain
                    };
                    let size = usize::try_from(sec.size).expect("prevalidated patch size");
                    let zero_to = usize::try_from(*zero_to).expect("prevalidated patch slot size");
                    let saved: Vec<(usize, Vec<u8>)> = windows
                        .iter()
                        .map(|&(lo, hi)| (lo, map[off + lo..off + hi].to_vec()))
                        .collect();
                    map[off..off + size].copy_from_slice(&pf.data[sec.src_off..sec.src_off + size]);
                    for (lo, bytes) in saved {
                        map[off + lo..off + lo + bytes.len()].copy_from_slice(&bytes);
                    }
                    if zero_to > size {
                        refill(&mut map, off + size, off + zero_to);
                    }
                }
                PatchMode::FieldWrites { writes } => {
                    for &(off, val, width) in writes {
                        let o = usize::try_from(off).expect("prevalidated field-repair offset");
                        let w = usize::from(width);
                        map[o..o + w].copy_from_slice(&val.to_le_bytes()[..w]);
                    }
                }
                PatchMode::Resize {
                    new_size,
                    slot,
                    transplants,
                    ..
                } => {
                    let Some(off) = sec
                        .out_off
                        .map(|offset| usize::try_from(offset).expect("prevalidated patch offset"))
                    else {
                        continue; // drift in a section the output does not contain
                    };
                    let new_size = usize::try_from(*new_size).expect("prevalidated new patch size");
                    let slot = usize::try_from(*slot).expect("prevalidated patch slot size");
                    // Recover every relocation's applied value from its OLD
                    // output position BEFORE overwriting, then place it at
                    // the new position: PC-relative stored values shift by
                    // exactly (old_off - new_off) — same section base on
                    // both sides — and absolute values copy verbatim. The
                    // shifted value is range-rechecked; failure aborts the
                    // patch and the caller runs the full link. The planner
                    // has already reduced target relocation numbers to raw
                    // integer semantics; instruction relocations never get
                    // here.
                    use bald_input_cache_patch::PatchReloc;
                    let mut writes: Vec<(usize, u64, u32)> = Vec::with_capacity(transplants.len());
                    for &(old_off, new_off, kind) in transplants {
                        let delta = i64::from(old_off) - i64::from(new_off);
                        let old_offset =
                            usize::try_from(old_off).expect("prevalidated old transplant offset");
                        let new_offset =
                            usize::try_from(new_off).expect("prevalidated new transplant offset");
                        let (v, width): (u64, u32) = match kind {
                            PatchReloc::Pc(2) => {
                                let old = i16::from_le_bytes(
                                    map[off + old_offset..off + old_offset + 2]
                                        .try_into()
                                        .expect("prevalidated PC16 transplant"),
                                );
                                let old = i64::from(old);
                                let adj = old + delta;
                                let adj = i16::try_from(adj)
                                    .expect("prevalidated transplanted PC16 value");
                                (u64::from(adj.cast_unsigned()), 2)
                            }
                            PatchReloc::Pc(4) => {
                                let old = i32::from_le_bytes(
                                    map[off + old_offset..off + old_offset + 4]
                                        .try_into()
                                        .expect("prevalidated PC32 transplant"),
                                );
                                let old = i64::from(old);
                                let adj = old + delta;
                                let adj = i32::try_from(adj)
                                    .expect("prevalidated transplanted PC32 value");
                                (u64::from(adj.cast_unsigned()), 4)
                            }
                            PatchReloc::Pc(8) => {
                                let old = i64::from_le_bytes(
                                    map[off + old_offset..off + old_offset + 8]
                                        .try_into()
                                        .expect("prevalidated PC64 transplant"),
                                );
                                (old.wrapping_add(delta).cast_unsigned(), 8)
                            }
                            PatchReloc::Abs(width @ (2 | 4 | 8)) => {
                                let width_usize = usize::from(width);
                                let mut bytes = [0u8; 8];
                                let start = off + old_offset;
                                bytes[..width_usize].copy_from_slice(
                                    map.get(start..start + width_usize)
                                        .expect("prevalidated absolute transplant"),
                                );
                                (u64::from_le_bytes(bytes), u32::from(width))
                            }
                            _ => unreachable!("prevalidated relocation transplant width"),
                        };
                        writes.push((off + new_offset, v, width));
                    }
                    map[off..off + new_size]
                        .copy_from_slice(&pf.data[sec.src_off..sec.src_off + new_size]);
                    refill(&mut map, off + new_size, off + slot);
                    for (pos, v, width) in writes {
                        let width = usize::try_from(width).expect("prevalidated transplant width");
                        map[pos..pos + width].copy_from_slice(&v.to_le_bytes()[..width]);
                    }
                }
            }
        }
    }
    if let Some(range) = build_id_range {
        map[range.clone()].fill(0);
        let digest = build_id_digest(&map);
        let len = range.len();
        map[range].copy_from_slice(&digest[..len]);
    }
    // No flush: the page cache is coherent for any subsequent reader and
    // the kernel writes dirty pages back on its own — the same policy as
    // the full link's write path (an msync here measured 400 ms of
    // synchronous writeback on a 47 MB output).
    drop(map);
    // Match a full link's observable result: the file was written to.
    file.set_times(std::fs::FileTimes::new().set_modified(std::time::SystemTime::now()))
        .with_context(|| {
            format!(
                "cannot update patched output timestamp for {}",
                path.display()
            )
        })?;
    Ok(())
}

/// A build-id needs stable, well-distributed change detection, not password
/// hashing. Eight independent 128-bit streams fold 128 bytes per iteration;
/// AES-NI supplies the nonlinear byte diffusion in eight instructions and the
/// independent accumulators hide its latency. Chunks remain independently
/// hashable and can therefore overlap the metadata tail above. The portable
/// AES-round fallback produces exactly the same bytes on other targets.
pub const DIGEST_CHUNK: usize = 1 << 20;
const DIGEST_LANES: usize = 8;
const DIGEST_PRIME64: u64 = 0x0000_0100_0000_01b3;
pub type DigestPartial = [[u8; 16]; DIGEST_LANES];

const AES_SBOX: [u8; 256] = [
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
];

#[inline]
fn digest_seeds(ci: usize) -> DigestPartial {
    let x = (ci as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15);
    std::array::from_fn(|lane| {
        let a = 0x243f_6a88_85a3_08d3u64
            ^ x.rotate_left(u32::try_from(lane * 7).expect("digest lane rotation fits u32"))
            ^ (lane as u64).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        let b = 0x1319_8a2e_0370_7344u64
            ^ x.rotate_right(u32::try_from(lane * 9).expect("digest lane rotation fits u32"))
            ^ (lane as u64).wrapping_mul(0x94d0_49bb_1331_11eb);
        let mut out = [0u8; 16];
        out[..8].copy_from_slice(&a.to_le_bytes());
        out[8..].copy_from_slice(&b.to_le_bytes());
        out
    })
}

#[inline]
fn aes_xtime(x: u8) -> u8 {
    (x << 1) ^ (0x1b & (0u8.wrapping_sub(x >> 7)))
}

fn digest_aes_round(state: [u8; 16], key: &[u8; 16]) -> [u8; 16] {
    let mut shifted = [0u8; 16];
    for c in 0..4 {
        for r in 0..4 {
            shifted[4 * c + r] = AES_SBOX[state[4 * ((c + r) & 3) + r] as usize];
        }
    }
    let mut out = [0u8; 16];
    for c in 0..4 {
        let i = 4 * c;
        let [a, b, c_, d] = shifted[i..i + 4].try_into().unwrap();
        let all = a ^ b ^ c_ ^ d;
        out[i] = a ^ all ^ aes_xtime(a ^ b) ^ key[i];
        out[i + 1] = b ^ all ^ aes_xtime(b ^ c_) ^ key[i + 1];
        out[i + 2] = c_ ^ all ^ aes_xtime(c_ ^ d) ^ key[i + 2];
        out[i + 3] = d ^ all ^ aes_xtime(d ^ a) ^ key[i + 3];
    }
    out
}

fn digest_tail(mut h: DigestPartial, chunk: &[u8], mut off: usize) -> DigestPartial {
    let mut lane = (off / 16) & (DIGEST_LANES - 1);
    while off + 16 <= chunk.len() {
        let key: &[u8; 16] = chunk[off..off + 16].try_into().unwrap();
        h[lane] = digest_aes_round(h[lane], key);
        off += 16;
        lane = (lane + 1) & (DIGEST_LANES - 1);
    }
    if off < chunk.len() {
        let mut key = [0u8; 16];
        key[..chunk.len() - off].copy_from_slice(&chunk[off..]);
        h[lane] = digest_aes_round(h[lane], &key);
    }
    h
}

pub fn digest_chunk_scalar(ci: usize, chunk: &[u8]) -> DigestPartial {
    digest_tail(digest_seeds(ci), chunk, 0)
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "aes")]
/// # Safety
///
/// The caller must ensure that the current CPU supports AES-NI.
pub unsafe fn digest_chunk_aes(ci: usize, chunk: &[u8]) -> DigestPartial {
    use std::arch::x86_64::{__m128i, _mm_aesenc_si128, _mm_loadu_si128, _mm_storeu_si128};

    let mut h = digest_seeds(ci);
    let mut off = 0usize;
    // SAFETY: all vector accesses are unaligned; the loop bound proves each
    // 16-byte input load in range and `h` is exactly 128 writable bytes.
    unsafe {
        let mut s0 = _mm_loadu_si128(h[0].as_ptr().cast::<__m128i>());
        let mut s1 = _mm_loadu_si128(h[1].as_ptr().cast::<__m128i>());
        let mut s2 = _mm_loadu_si128(h[2].as_ptr().cast::<__m128i>());
        let mut s3 = _mm_loadu_si128(h[3].as_ptr().cast::<__m128i>());
        let mut s4 = _mm_loadu_si128(h[4].as_ptr().cast::<__m128i>());
        let mut s5 = _mm_loadu_si128(h[5].as_ptr().cast::<__m128i>());
        let mut s6 = _mm_loadu_si128(h[6].as_ptr().cast::<__m128i>());
        let mut s7 = _mm_loadu_si128(h[7].as_ptr().cast::<__m128i>());
        while off + 128 <= chunk.len() {
            let p = chunk.as_ptr().add(off);
            s0 = _mm_aesenc_si128(s0, _mm_loadu_si128(p.cast::<__m128i>()));
            s1 = _mm_aesenc_si128(s1, _mm_loadu_si128(p.add(16).cast::<__m128i>()));
            s2 = _mm_aesenc_si128(s2, _mm_loadu_si128(p.add(32).cast::<__m128i>()));
            s3 = _mm_aesenc_si128(s3, _mm_loadu_si128(p.add(48).cast::<__m128i>()));
            s4 = _mm_aesenc_si128(s4, _mm_loadu_si128(p.add(64).cast::<__m128i>()));
            s5 = _mm_aesenc_si128(s5, _mm_loadu_si128(p.add(80).cast::<__m128i>()));
            s6 = _mm_aesenc_si128(s6, _mm_loadu_si128(p.add(96).cast::<__m128i>()));
            s7 = _mm_aesenc_si128(s7, _mm_loadu_si128(p.add(112).cast::<__m128i>()));
            off += 128;
        }
        _mm_storeu_si128(h[0].as_mut_ptr().cast::<__m128i>(), s0);
        _mm_storeu_si128(h[1].as_mut_ptr().cast::<__m128i>(), s1);
        _mm_storeu_si128(h[2].as_mut_ptr().cast::<__m128i>(), s2);
        _mm_storeu_si128(h[3].as_mut_ptr().cast::<__m128i>(), s3);
        _mm_storeu_si128(h[4].as_mut_ptr().cast::<__m128i>(), s4);
        _mm_storeu_si128(h[5].as_mut_ptr().cast::<__m128i>(), s5);
        _mm_storeu_si128(h[6].as_mut_ptr().cast::<__m128i>(), s6);
        _mm_storeu_si128(h[7].as_mut_ptr().cast::<__m128i>(), s7);
    }
    digest_tail(h, chunk, off)
}

pub fn digest_chunk_partial(ci: usize, chunk: &[u8]) -> DigestPartial {
    #[cfg(target_arch = "x86_64")]
    if std::arch::is_x86_feature_detected!("aes") {
        // SAFETY: guarded by the runtime AES-NI test.
        return unsafe { digest_chunk_aes(ci, chunk) };
    }
    digest_chunk_scalar(ci, chunk)
}

pub fn digest_partials(data: &[u8], from: usize, to: usize) -> Vec<DigestPartial> {
    let lo = (from * DIGEST_CHUNK).min(data.len());
    let hi = (to * DIGEST_CHUNK).min(data.len());
    digest_partials_from(&data[lo..hi], from)
}

pub fn digest_partials_from(data: &[u8], first_chunk: usize) -> Vec<DigestPartial> {
    data.par_chunks(DIGEST_CHUNK)
        .enumerate()
        .map(|(k, chunk)| digest_chunk_partial(first_chunk + k, chunk))
        .collect()
}

#[inline]
fn digest_avalanche(mut x: u64) -> u64 {
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}

pub fn digest_finish(
    partials: &[DigestPartial],
    len: usize,
) -> [u8; bald_layout_types::BUILD_ID_LEN] {
    let mut h = [
        0x243f_6a88_85a3_08d3u64,
        0x1319_8a2e_0370_7344,
        0xa409_3822_299f_31d0,
    ];
    for (ci, p) in partials.iter().enumerate() {
        for (lane, lane_hash) in p.iter().enumerate() {
            let tag = ((ci as u64) << 32) ^ (lane as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15);
            let lo = u64::from_le_bytes(lane_hash[..8].try_into().unwrap()) ^ tag;
            let hi = u64::from_le_bytes(lane_hash[8..].try_into().unwrap()) ^ tag.rotate_left(29);
            let d = lane % 3;
            h[d] = (h[d] ^ digest_avalanche(lo))
                .wrapping_mul(DIGEST_PRIME64)
                .rotate_left(17);
            let e = (d + 1) % 3;
            h[e] = (h[e] ^ digest_avalanche(hi))
                .wrapping_mul(DIGEST_PRIME64)
                .rotate_left(23);
        }
    }
    let all = h[0] ^ h[1].rotate_left(21) ^ h[2].rotate_left(43) ^ len as u64;
    for (lane, v) in h.iter_mut().enumerate() {
        *v = digest_avalanche(
            *v ^ all.rotate_left(u32::try_from(lane * 19).expect("digest lane rotation fits u32")),
        );
    }
    let mut bytes = [0u8; 24];
    for (lane, v) in h.iter().enumerate() {
        bytes[lane * 8..lane * 8 + 8].copy_from_slice(&v.to_le_bytes());
    }
    let mut out = [0u8; bald_layout_types::BUILD_ID_LEN];
    out.copy_from_slice(&bytes[..bald_layout_types::BUILD_ID_LEN]);
    out
}

pub fn build_id_digest(data: &[u8]) -> [u8; bald_layout_types::BUILD_ID_LEN] {
    let partials = digest_partials(data, 0, data.len().div_ceil(DIGEST_CHUNK));
    digest_finish(&partials, data.len())
}

#[cfg(test)]
mod patched_exec_range_tests {
    use super::*;
    use bald_elf::SHF_EXECINSTR;
    use bald_elf_abi::Shdr;
    use bald_layout_types::EHDR_SIZE;
    use bytemuck::Zeroable;

    fn output_with_section(section: Shdr) -> Vec<u8> {
        let mut ident = [0u8; 16];
        ident[..4].copy_from_slice(&ELF_MAGIC);
        ident[4] = ELFCLASS64;
        ident[5] = ELFDATA2LSB;
        ident[6] = EV_CURRENT;
        let header = Ehdr {
            e_ident: ident,
            e_machine: Arch::X86_64.e_machine(),
            e_shoff: EHDR_SIZE,
            e_ehsize: u16::try_from(EHDR_SIZE).expect("ELF header size fits u16"),
            e_shentsize: u16::try_from(std::mem::size_of::<Shdr>())
                .expect("section-header size fits u16"),
            e_shnum: 1,
            ..Ehdr::zeroed()
        };
        let mut output = vec![0u8; 512];
        let section_start = usize::try_from(EHDR_SIZE).expect("ELF header size fits usize");
        output[..section_start].copy_from_slice(bytemuck::bytes_of(&header));
        output[section_start..section_start + std::mem::size_of::<Shdr>()]
            .copy_from_slice(bytemuck::bytes_of(&section));
        output
    }

    #[test]
    fn reads_executable_ranges_from_valid_output() {
        let section = Shdr {
            sh_flags: SHF_EXECINSTR,
            sh_offset: 256,
            sh_size: 32,
            ..Shdr::zeroed()
        };
        let (arch, ranges) = patched_exec_ranges(&output_with_section(section)).unwrap();
        assert_eq!(arch, Arch::X86_64);
        assert_eq!(ranges, [(256, 288)]);
    }

    #[test]
    fn reads_extended_section_count_from_section_zero() {
        let section = Shdr {
            sh_flags: SHF_EXECINSTR,
            sh_offset: 256,
            sh_size: 32,
            ..Shdr::zeroed()
        };
        let mut output = output_with_section(section);
        let section_start = usize::try_from(EHDR_SIZE).unwrap();
        let mut header: Ehdr = bytemuck::pod_read_unaligned(&output[..section_start]);
        header.e_shnum = 0;
        output[..section_start].copy_from_slice(bytemuck::bytes_of(&header));
        let zero = Shdr {
            sh_size: 2,
            ..Shdr::zeroed()
        };
        let section_size = std::mem::size_of::<Shdr>();
        output[section_start..section_start + section_size]
            .copy_from_slice(bytemuck::bytes_of(&zero));
        output[section_start + section_size..section_start + section_size * 2]
            .copy_from_slice(bytemuck::bytes_of(&section));

        let (_, ranges) = patched_exec_ranges(&output).unwrap();
        assert_eq!(ranges, [(256, 288)]);
    }

    #[test]
    fn rejects_malformed_output_metadata() {
        assert!(patched_exec_ranges(&[]).is_err());

        let section = Shdr {
            sh_flags: SHF_EXECINSTR,
            sh_offset: 500,
            sh_size: 32,
            ..Shdr::zeroed()
        };
        assert!(patched_exec_ranges(&output_with_section(section)).is_err());
    }
}
