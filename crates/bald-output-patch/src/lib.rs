//! ELF header emission and shape-preserving output patching.

pub mod preview;

use anyhow::{Context, Result};
use bald_error::InternalErrorExt as _;
use rayon::prelude::*;

use bald_elf_abi::{Ehdr, Ehdr32, Phdr, Phdr32};
use bald_elf_types::{
    Arch, EI_OSABI, ELF_MAGIC, ELFCLASS64, ELFDATA2LSB, ELFOSABI_GNU, ET_EXEC, EV_CURRENT, PF_R,
    PF_W, PF_X, PT_DYNAMIC, PT_GNU_EH_FRAME, PT_GNU_PROPERTY, PT_GNU_RELRO, PT_GNU_SFRAME,
    PT_GNU_STACK, PT_INTERP, PT_LOAD, PT_NOTE, PT_NULL, PT_PHDR, PT_TLS, SHN_LORESERVE, SHN_XINDEX,
};
use bald_layout_merge_types::{OutputSection, OutputSectionId};
use bald_layout_placement::Segment;
use bald_layout_placement::ehdr_size;
use bald_layout_placement::phdr_size;
use bald_layout_placement::shdr_size;
use bald_layout_records::NoteSegment;
use bald_layout_types::TlsInfo;
use bald_output_digest::{
    DIGEST_CHUNK, DIGEST_LEN, DigestPartial, build_id_digest, digest_chunk_partial, digest_finish,
};
use bald_output_patch_validate::{
    ValidatedPatchOperation, ValidatedWrite, patched_exec_ranges, validate_patch_plan,
};

const PT_RISCV_ATTRIBUTES: u32 = 0x7000_0003;

#[derive(Clone, Copy)]
pub struct DynamicHeaderSections {
    pub interp: Option<OutputSectionId>,
    pub dynamic: Option<OutputSectionId>,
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
    /// A GNU-mode PIE executable: ld writes ET_EXEC for one whose lowest
    /// PT_LOAD is not at 0 (`-pie -Ttext-segment=0x400000`).
    pub gnu_pie_executable: bool,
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
    pub note_segments: &'a [NoteSegment],
    pub eh_hdr_sec: Option<OutputSectionId>,
    pub sframe_sec: Option<OutputSectionId>,
    pub tls: Option<TlsInfo>,
    pub stack_exec: bool,
    pub gnu_stack: Option<u64>,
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
        return Err(bald_error::internal(
            "internal error: section-header offset and count disagree",
        ));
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
        return write_headers(
            out,
            (arch, layout.gnu_pie_executable),
            &ehdr,
            layout.phnum,
            script,
        );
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
        // The table is wherever the LOAD that maps it puts it. A script
        // may leave the headers out of every LOAD, and then there is no
        // address to give: an image with an interpreter needs one, which ld
        // reports as this error; anything else goes without, as ld's
        // shared libraries always do, its slot left PT_NULL.
        let table_end = ehdr_len
            .checked_add(table_size)
            .context("program-header table size overflows")?;
        let covering = layout.segments.iter().find(|seg| {
            seg.offset <= ehdr_len && table_end <= seg.offset.saturating_add(seg.filesz)
        });
        match covering {
            Some(seg) => phdrs.push(readonly_phdr(
                PT_PHDR,
                ehdr_len,
                seg.vaddr + (ehdr_len - seg.offset),
                table_size,
                arch.word_size(),
            )),
            None if dynamic.interp.is_some() => {
                return Err(bald_error::invalid_invocation(
                    "PHDR segment not covered by LOAD segment: the script leaves no room \
                     for the program headers below its first section",
                ));
            }
            None => phdrs.push(Phdr {
                p_type: PT_NULL,
                ..bytemuck::Zeroable::zeroed()
            }),
        }
        if let Some(is) = dynamic.interp {
            phdrs.push(section_phdr(
                layout.outsecs,
                is,
                "interpreter",
                PT_INTERP,
                1,
            )?);
        }
    }
    phdrs.extend(layout.segments.iter().map(|seg| {
        // 1 under -N/-n: nothing in the image is page-separated, and saying
        // otherwise would claim an alignment the file does not have. A
        // section aligned beyond the page raises it, as in lld.
        let p_align = if layout.load_align == 1 {
            1
        } else {
            layout.load_align.max(seg.align)
        };
        Phdr {
            p_type: PT_LOAD,
            p_flags: seg.flags,
            // A LOAD with nothing in the file (NOBITS alone) still names a
            // place in it, the lowest congruent to its address, as GNU ld
            // does: past the end, llvm-objcopy refuses the image.
            p_offset: if seg.filesz == 0 {
                seg.vaddr % p_align.max(1)
            } else {
                seg.offset
            },
            p_vaddr: seg.vaddr,
            // Only a script's AT separates the two: firmware runs .data from
            // RAM and is flashed with it sitting in ROM.
            p_paddr: seg.paddr,
            p_filesz: seg.filesz,
            p_memsz: seg.memsz,
            p_align,
        }
    }));
    if let Some(relro) = layout.relro {
        let mut phdr = readonly_phdr(PT_GNU_RELRO, relro.offset, relro.addr, relro.size, 1);
        // The region is rounded out to a page its LOAD may only reserve in
        // memory (nothing written follows `.got`): the file holds no more of
        // it than of that LOAD, as in lld. Past the end of the file,
        // llvm-objcopy refuses the image.
        if let Some(seg) = layout
            .segments
            .iter()
            .find(|seg| seg.vaddr <= relro.addr && relro.addr < seg.vaddr + seg.memsz)
        {
            phdr.p_filesz = relro
                .size
                .min((seg.vaddr + seg.filesz).saturating_sub(relro.addr));
        }
        phdrs.push(phdr);
    }
    if let Some(dynamic) = layout.dynamic.and_then(|sections| sections.dynamic) {
        let dynsec = layout
            .outsecs
            .get(dynamic.index())
            .internal_context("internal error: missing dynamic output section")?;
        phdrs.push(Phdr {
            p_type: PT_DYNAMIC,
            // glibc relocates the table in place unless PT_DYNAMIC says it
            // is read-only, which `-z rodynamic` needs it to say.
            p_flags: PF_R
                | if dynsec.flags & bald_elf_types::SHF_WRITE != 0 {
                    PF_W
                } else {
                    0
                },
            p_offset: dynsec.offset,
            p_vaddr: dynsec.addr,
            p_paddr: dynsec.addr,
            p_filesz: dynsec.size,
            p_memsz: dynsec.size,
            p_align: dynsec.align,
        });
    }
    if let Some(gp) = layout.gnu_property_sec {
        phdrs.push(section_phdr(
            layout.outsecs,
            gp,
            "GNU property",
            PT_GNU_PROPERTY,
            if arch.is_32bit() { 4 } else { 8 },
        )?);
    }
    for segment in layout.note_segments {
        phdrs.push(readonly_phdr(
            PT_NOTE,
            segment.offset,
            segment.address,
            segment.size,
            segment.align,
        ));
    }
    if let Some(hdr_sec) = layout.eh_hdr_sec {
        phdrs.push(section_phdr(
            layout.outsecs,
            hdr_sec,
            "EH-frame header",
            PT_GNU_EH_FRAME,
            4,
        )?);
    }
    if let Some(sframe) = layout.sframe_sec {
        phdrs.push(section_phdr(
            layout.outsecs,
            sframe,
            "SFrame",
            PT_GNU_SFRAME,
            8,
        )?);
    }
    if let Some(tls) = layout.tls {
        phdrs.push(Phdr {
            p_type: PT_TLS,
            p_flags: PF_R,
            p_offset: tls.offset,
            p_vaddr: tls.vaddr,
            p_paddr: tls.paddr,
            p_filesz: tls.filesz,
            p_memsz: tls.memsz,
            p_align: tls.align,
        });
    }
    // The unwind index table, which the EHABI unwinder finds through this.
    if let Some(exidx) = arch
        .is_arm()
        .then(|| bald_arm_exidx::segment(layout.outsecs))
        .flatten()
    {
        phdrs.push(readonly_phdr(
            bald_elf_arm::PT_ARM_EXIDX,
            exidx.offset,
            exidx.addr,
            exidx.size,
            4,
        ));
    }
    // Binutils reconstructs this segment when stripping RISC-V images. It
    // must have a program-header slot even though the attributes are not loaded.
    if arch.is_riscv() {
        for sec in layout
            .outsecs
            .iter()
            .filter(|s| s.sh_type == bald_elf_types::SHT_RISCV_ATTRIBUTES)
        {
            phdrs.push(readonly_phdr(
                PT_RISCV_ATTRIBUTES,
                sec.offset,
                sec.addr,
                sec.size,
                sec.align,
            ));
        }
    }
    // `-z stack-size=N` asks the loader for a stack of N bytes, and the
    // header's p_memsz is the whole of how that is said.
    phdrs.extend(layout.gnu_stack.map(|size| Phdr {
        p_type: PT_GNU_STACK,
        p_flags: PF_R | PF_W | if layout.stack_exec { PF_X } else { 0 },
        p_offset: 0,
        p_vaddr: 0,
        p_paddr: 0,
        p_filesz: 0,
        p_memsz: size,
        p_align: 0,
    }));
    // A segment that describes sections inside a LOAD is loaded where they
    // are: its p_paddr follows the LOAD's, which a script's AT can move.
    let loads: Vec<(u64, u64, u64)> = layout
        .segments
        .iter()
        .map(|seg| (seg.vaddr, seg.memsz, seg.paddr))
        .collect();
    for phdr in phdrs
        .iter_mut()
        .filter(|p| !matches!(p.p_type, PT_LOAD | PT_GNU_STACK | PT_NULL))
    {
        if let Some(&(vaddr, _, paddr)) = loads
            .iter()
            .find(|&&(vaddr, memsz, _)| (vaddr..vaddr + memsz.max(1)).contains(&phdr.p_vaddr))
        {
            phdr.p_paddr = paddr + (phdr.p_vaddr - vaddr);
        }
    }
    let real_phnum = layout
        .phnum
        .checked_sub(layout.spare_program_headers)
        .context("spare program-header count exceeds total count")?;
    if u64::try_from(phdrs.len()).context("program-header count exceeds u64")? != real_phnum {
        return Err(bald_error::internal(
            "internal error: planned and emitted real program-header counts differ",
        ));
    }
    for _ in 0..layout.spare_program_headers {
        phdrs.push(Phdr {
            p_type: PT_NULL,
            ..bytemuck::Zeroable::zeroed()
        });
    }
    write_headers(
        out,
        (arch, layout.gnu_pie_executable),
        &ehdr,
        layout.phnum,
        &phdrs,
    )
}

/// A read-only segment whose file and memory images are the same size.
fn readonly_phdr(p_type: u32, offset: u64, addr: u64, size: u64, align: u64) -> Phdr {
    Phdr {
        p_type,
        p_flags: PF_R,
        p_offset: offset,
        p_vaddr: addr,
        p_paddr: addr,
        p_filesz: size,
        p_memsz: size,
        p_align: align,
    }
}

/// A read-only segment covering exactly the output section `id`, which
/// layout promised holds `what`.
fn section_phdr(
    outsecs: &[OutputSection],
    id: OutputSectionId,
    what: &str,
    p_type: u32,
    align: u64,
) -> Result<Phdr> {
    let sec = outsecs
        .get(id.index())
        .with_internal_context(|| format!("internal error: missing {what} output section"))?;
    Ok(readonly_phdr(p_type, sec.offset, sec.addr, sec.size, align))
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
    (arch, gnu_pie_executable): (Arch, bool),
    ehdr: &Ehdr,
    expected_phnum: u64,
    phdrs: &[Phdr],
) -> Result<()> {
    // BFD's assign_file_positions_except_relocs: a PIE whose lowest PT_LOAD
    // p_vaddr is non-zero cannot be relocated as a whole, so it is ET_EXEC.
    let mut ehdr = *ehdr;
    if gnu_pie_executable
        && (phdrs.iter().filter(|p| p.p_type == PT_LOAD))
            .map(|p| p.p_vaddr)
            .min()
            .is_some_and(|vaddr| vaddr != 0)
    {
        ehdr.e_type = ET_EXEC;
    }
    let ehdr = &ehdr;
    if u64::try_from(phdrs.len()).context("program-header count exceeds u64")? != expected_phnum {
        return Err(bald_error::internal(
            "internal error: planned and emitted program-header counts differ",
        ));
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
        return Err(bald_error::internal(
            "internal error: ELF header width does not match its class",
        ));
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
    if arch.big_endian() {
        let class = bald_elf_byteorder::Class::of(arch.is_32bit());
        ehdr_out[bald_elf_types::EI_DATA] = bald_elf_types::ELFDATA2MSB;
        bald_elf_byteorder::swap_records(ehdr_out, class.ehdr);
        bald_elf_byteorder::swap_records(phdr_out, class.phdr);
    }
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
/// order. Returns the byte ranges it rewrote.
pub fn patch_output_mode(
    path: &std::path::Path,
    plan: &bald_input_cache_patch::PatchPlan,
    output_transaction: &bald_output_io::OutputTransaction,
    mode: bald_output_io::OutputMode,
) -> Result<Vec<std::ops::Range<usize>>> {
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
    let validated = validate_patch_plan(&map, plan)?;
    // Validation failure falls back to a full link without touching the old
    // output. Stage it only once this path is committed to mutation.
    bald_output_io::stage_for_patch(path, &file, output_transaction, mode)?;
    let refill = |map: &mut [u8], from: usize, to: usize| {
        if to <= from {
            return;
        }
        if exec_ranges.iter().any(|&(a, b)| from >= a && to <= b) {
            bald_elf_code_fill::code_fill_for(arch, plan.lld, &mut map[from..to], from as u64);
        } else {
            map[from..to].fill(0);
        }
    };
    let (operations, build_id_range) = validated.into_parts();
    let mut dirty = Vec::with_capacity(operations.len() * 2 + 1);
    for operation in &operations {
        match operation {
            ValidatedPatchOperation::CodeRewrites(rewrite) => {
                rewrite
                    .observe(&map)
                    .context("code transformation was already observed or exceeded the output")?;
            }
            ValidatedPatchOperation::Window(patch) => {
                let saved: Vec<_> = patch
                    .windows()
                    .iter()
                    .map(|&range| (range, map[range.as_range()].to_vec()))
                    .collect();
                map[patch.output().as_range()].copy_from_slice(patch.input());
                for (range, bytes) in saved {
                    map[range.as_range()].copy_from_slice(&bytes);
                }
                refill(&mut map, patch.output().end(), patch.slot().end());
                dirty.extend([patch.output().as_range(), patch.slot().as_range()]);
            }
            ValidatedPatchOperation::Gaps(patch) => {
                for copy in patch.copies() {
                    map[copy.output().as_range()].copy_from_slice(copy.input());
                    dirty.push(copy.output().as_range());
                }
                refill(&mut map, patch.output().end(), patch.slot().end());
                dirty.extend([patch.output().as_range(), patch.slot().as_range()]);
            }
            ValidatedPatchOperation::FieldWrite(write) => {
                apply_validated_write(&mut map, write);
                dirty.push(write.output().as_range());
            }
            ValidatedPatchOperation::Resize(patch) => {
                map[patch.output().as_range()].copy_from_slice(patch.input());
                refill(&mut map, patch.output().end(), patch.slot().end());
                dirty.extend([patch.output().as_range(), patch.slot().as_range()]);
                for write in patch.writes() {
                    apply_validated_write(&mut map, write);
                    dirty.push(write.output().as_range());
                }
            }
        }
    }
    for operation in &operations {
        if let ValidatedPatchOperation::CodeRewrites(rewrite) = operation {
            rewrite
                .apply_observed(&mut map)
                .context("landing-pad observations were unavailable")?;
            dirty.extend(
                rewrite
                    .sites
                    .iter()
                    .map(|&(at, _)| at as usize..at as usize + 4),
            );
        }
    }
    if let Some(range) = build_id_range {
        map[range.as_range()].fill(0);
        let digest = build_id_bytes(&map, range.len());
        map[range.as_range()].copy_from_slice(&digest);
        dirty.push(range.as_range());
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
    Ok(dirty)
}

#[inline]
fn apply_validated_write(map: &mut [u8], write: &ValidatedWrite) {
    map[write.output().as_range()].copy_from_slice(write.bytes());
}

const _: () = assert!(DIGEST_LEN == bald_layout_types::BUILD_ID_LEN);

/// A full link's build-ID hash state, kept when a later step rewrites the
/// ELF header and tail (in-place `--gdb-index`). Rehashing only what that
/// step changed gives the ID of the finished file, which is also what a
/// patch computes.
pub struct RetainedBuildId {
    pub partials: Vec<DigestPartial>,
    pub descriptor: usize,
    pub len: usize,
}

impl RetainedBuildId {
    /// The build ID of `file`, whose bytes changed only in chunk 0 and from
    /// `tail_at` on, hashed with the descriptor zeroed: `len` bytes.
    pub fn redigest(mut self, file: &[u8], tail_at: usize) -> Vec<u8> {
        let descriptor = self.descriptor..self.descriptor + self.len;
        if self.len > bald_layout_types::BUILD_ID_LEN {
            // SHA-256 keeps no partial state: hash the file again.
            let mut owned = file.to_vec();
            owned[descriptor].fill(0);
            return build_id_bytes(&owned, self.len);
        }
        let chunk = |k: usize| {
            let range = k * DIGEST_CHUNK..((k + 1) * DIGEST_CHUNK).min(file.len());
            if range.start < descriptor.end && descriptor.start < range.end {
                let mut owned = file[range.clone()].to_vec();
                let zero = descriptor.start.max(range.start) - range.start
                    ..descriptor.end.min(range.end) - range.start;
                owned[zero].fill(0);
                digest_chunk_partial(k, &owned)
            } else {
                digest_chunk_partial(k, &file[range])
            }
        };
        let keep = (tail_at / DIGEST_CHUNK).min(self.partials.len());
        self.partials.truncate(keep);
        if keep > 0 {
            self.partials[0] = chunk(0);
        }
        let chunks = file.len().div_ceil(DIGEST_CHUNK);
        self.partials
            .par_extend((keep..chunks).into_par_iter().map(chunk));
        digest_finish(&self.partials, file.len())[..self.len].to_vec()
    }
}

/// The `len`-byte build ID of `data`, whose descriptor is zero: bald's own
/// digest, or for `--build-id=sha256`'s 32 bytes a real SHA-256.
pub fn build_id_bytes(data: &[u8], len: usize) -> Vec<u8> {
    if len > bald_layout_types::BUILD_ID_LEN {
        bald_sha256::sha256(data)[..len].to_vec()
    } else {
        build_id_digest(data)[..len].to_vec()
    }
}

#[cfg(test)]
mod patched_exec_range_tests {
    use super::*;
    use bald_elf_abi::Shdr;
    use bald_elf_types::SHF_EXECINSTR;
    use bald_layout_placement::EHDR_SIZE;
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
