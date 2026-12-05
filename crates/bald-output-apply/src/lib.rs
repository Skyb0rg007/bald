use anyhow::{Result, bail};
use bald_elf_types::{Arch, R_X86_64_32, R_X86_64_64, R_X86_64_NONE};
use bald_input_types::ObjectFile;
use bald_output_apply_aarch64 as aarch64;
use bald_output_apply_errors::reloc_err;
use bald_output_apply_merge::{self as merge, MergeState};
use bald_output_apply_riscv64 as riscv64;
use bald_output_apply_routing::{discarded, tls};
use bald_output_apply_types::{Job, RelocationLayout};
use bald_output_apply_util::{pc32_value, write32_at_off, write64_at_off};
use bald_output_apply_x86_64 as x86_64;
use bald_resolve_types::Resolution;
use bald_veneer_routes::calls::{Backend, Visitor};
/// A contiguous share of one section's relocations: table indices
/// `first..end`, writing the section's bytes from `base` on.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Part {
    base: usize,
    first: usize,
    end: usize,
}
const WHOLE: Part = Part { base: 0, first: 0, end: usize::MAX };
pub fn apply_relocations<'link>(
    job: &Job,
    dst: &mut [u8],
    obj: &ObjectFile<'link>,
    resolution: &Resolution<'link>,
    layout: &RelocationLayout<'_, 'link>,
    src: &'link [u8],
) -> Result<()> {
    let filtered = match layout.dynamic.as_ref().and_then(|dynamic| dynamic.recovered_direct) {
        Some(sites) => bald_reloc_recovery::filter::object(obj, job.section, sites)?,
        None => None,
    };
    let obj = filtered.as_ref().unwrap_or(obj);
    apply_section(job, dst, obj, resolution, layout, src)?;
    match layout.unapplied {
        Some(unapplied) if !unapplied.apply_relative || layout.arch != bald_elf_types::Arch::X86_64 => {
            bald_output_apply_routing::unapplied::clear_dynamic_places(job, dst, obj, resolution, layout, unapplied)
        }
        Some(_) | None => Ok(()),
    }
}
fn apply_section<'link>(
    job: &Job,
    dst: &mut [u8],
    obj: &ObjectFile<'link>,
    resolution: &Resolution<'link>,
    layout: &RelocationLayout<'_, 'link>,
    src: &'link [u8],
) -> Result<()> {
    if obj.lazy_relas.is_empty() && obj.relas.get(job.section.section().index()).is_empty() {
        return Ok(());
    }
    if layout.arch.is_riscv() {
        let merge_layout = merge::MergeLayout::new(layout, job, obj, resolution);
        let state = std::cell::OnceCell::new();
        // SAFETY: architecture appliers request only validated merge symbols, in this fixed context.
        let merged = |sym, addend| unsafe {
            state
                .get_or_init(|| std::cell::RefCell::new(MergeState::<false>::new(job, obj, &merge_layout)))
                .borrow_mut()
                .resolve(job, obj, &merge_layout, sym, addend)
        };
        if layout.arch.big_endian() {
            return riscv64::apply_section::<true>(job, dst, obj, resolution, layout, src, merged);
        }
        return riscv64::apply_section::<false>(job, dst, obj, resolution, layout, src, merged);
    }
    if layout.arch.is_ppc64() {
        return bald_output_apply_ppc64::apply_section(job, dst, obj, resolution, layout, src);
    }
    if layout.arch == Arch::Ppc32 {
        let merge_layout = merge::MergeLayout::new(layout, job, obj, resolution);
        let mut merge_state = MergeState::<false>::new(job, obj, &merge_layout);
        return bald_output_apply_ppc32::apply_section(
            job,
            dst,
            obj,
            resolution,
            layout,
            // SAFETY: the applier requests only validated merge symbols, in this fixed context.
            |sym, a| unsafe { merge_state.resolve(job, obj, &merge_layout, sym, a) },
        );
    }
    if layout.arch.is_loongarch() {
        let merge_layout = merge::MergeLayout::new(layout, job, obj, resolution);
        let mut merge_state = MergeState::<false>::new(job, obj, &merge_layout);
        return bald_output_apply_loongarch64::apply_section(
            job,
            dst,
            obj,
            resolution,
            layout,
            src,
            // SAFETY: the applier requests only validated merge symbols, in this fixed context.
            |sym, addend| unsafe { merge_state.resolve(job, obj, &merge_layout, sym, addend) },
        );
    }
    if layout.arch == Arch::Sparc64 {
        let merge_layout = merge::MergeLayout::new(layout, job, obj, resolution);
        let mut merge_state = MergeState::<false>::new(job, obj, &merge_layout);
        return bald_output_apply_sparc64::apply_section(
            job,
            dst,
            obj,
            resolution,
            layout,
            // SAFETY: the applier requests only validated merge symbols, in this fixed context.
            |sym, addend| unsafe { merge_state.resolve(job, obj, &merge_layout, sym, addend) },
        );
    }
    macro_rules! apply_arch {
        ($target:ident) => {
            apply_arch!($target, false)
        };
        ($target:ident, $merge_first:literal) => {
            apply_relocations_arch::<
                false,
                $merge_first,
                { matches!(Arch::$target, Arch::X86) },
                { matches!(Arch::$target, Arch::Arm | Arch::ArmBe) },
                { matches!(Arch::$target, Arch::Sh4 | Arch::Sh4Be) },
                { matches!(Arch::$target, Arch::S390x) },
                { matches!(Arch::$target, Arch::M68k) },
                { matches!(Arch::$target, Arch::ArmBe | Arch::Sh4Be) },
            >(job, dst, obj, resolution, layout, src, (), WHOLE)
        };
    }
    if layout.arch == Arch::Aarch64 {
        layout.veneer_route.visit(Aarch64Section::<false> { job, dst, obj, resolution, layout, src })
    } else if layout.arch == Arch::Aarch64Be {
        layout.veneer_route.visit(Aarch64Section::<true> { job, dst, obj, resolution, layout, src })
    } else if layout.arch == Arch::Sh4 {
        apply_arch!(Sh4)
    } else if layout.arch == Arch::Sh4Be {
        apply_arch!(Sh4Be)
    } else if layout.arch == Arch::S390x {
        apply_arch!(S390x)
    } else if layout.arch == Arch::M68k {
        apply_arch!(M68k)
    } else if layout.arch == Arch::Arm {
        apply_arch!(Arm)
    } else if layout.arch == Arch::ArmBe {
        apply_arch!(ArmBe)
    } else if layout.arch == Arch::X86 {
        if layout.many_merge_frags
            && obj.sections[job.section.section().index()].sh_flags & bald_elf_types::SHF_ALLOC == 0
        {
            apply_arch!(X86, true)
        } else {
            apply_arch!(X86)
        }
    } else if let Some(parts) = split_parts(job, dst.len(), obj, layout) {
        apply_x86_64_parts(job, dst, obj, resolution, layout, src, &parts)
    } else if layout.many_merge_frags
        && obj.sections[job.section.section().index()].sh_flags & bald_elf_types::SHF_ALLOC == 0
    {
        apply_arch!(X86_64, true)
    } else {
        apply_arch!(X86_64)
    }
}
/// A debug section of one huge object (a Rust fat-LTO crate's `.debug_info`:
/// 12 MB, 950k relocations) is one job, written by one worker. Its words
/// write only their own bytes, so it can be shared by offset: each share
/// starts at a relocation at least a word past the previous one, which is a
/// plain data word that consumes no neighbour. Relocations must be sorted.
fn split_parts(job: &Job, len: usize, obj: &ObjectFile<'_>, layout: &RelocationLayout<'_, '_>) -> Option<Vec<Part>> {
    // Split only tables big enough to be a link's tail: a debug link's many
    // ordinary objects already keep every worker busy one job each.
    const MIN: usize = 1 << 17;
    let shndx = job.section.section().index();
    if layout.report_errors.is_some()
        || obj.sections[shndx].sh_flags & bald_elf_types::SHF_ALLOC != 0
        || !layout.deletions.is_empty()
        || layout.x86_jump_flips.contains_key(&job.section)
        || obj.lazy_relas.binary_search_by_key(&(shndx as u32), |table| table.target).is_ok()
        || rayon::current_num_threads() < 2
    {
        return None;
    }
    let relas = obj.relas.get(shndx);
    let n = relas.len();
    if n < MIN || !(1..n).all(|i| relas.at(i - 1).r_offset <= relas.at(i).r_offset) {
        return None;
    }
    let word = |rtype: u32| {
        matches!(
            rtype,
            R_X86_64_NONE
                | R_X86_64_64
                | R_X86_64_32
                | bald_elf_types::R_X86_64_32S
                | bald_elf_types::R_X86_64_DTPOFF32
                | bald_elf_types::R_X86_64_DTPOFF64
        )
    };
    let shares = (rayon::current_num_threads() * 2).min(n >> 16);
    let mut parts = vec![WHOLE];
    parts[0].end = n;
    for share in 1..shares {
        let mut at = share * n / shares;
        while at < n && !(relas.at(at).r_offset >= relas.at(at - 1).r_offset + 8 && word(relas.at(at - 1).rtype())) {
            at += 1;
        }
        let base = usize::try_from(relas.at(at.min(n - 1)).r_offset).ok()?;
        if at >= n || at <= parts.last()?.first || base > len {
            continue;
        }
        parts.last_mut()?.end = at;
        parts.push(Part { base, first: at, end: n });
    }
    (parts.len() > 1).then_some(parts)
}
fn apply_x86_64_parts<'link>(
    job: &Job,
    dst: &mut [u8],
    obj: &ObjectFile<'link>,
    resolution: &Resolution<'link>,
    layout: &RelocationLayout<'_, 'link>,
    src: &'link [u8],
    parts: &[Part],
) -> Result<()> {
    use rayon::prelude::*;
    let mut shares = Vec::with_capacity(parts.len());
    let mut rest = &mut *dst;
    for (index, &part) in parts.iter().enumerate() {
        let next = parts.get(index + 1).map_or(part.base + rest.len(), |next| next.base);
        let (bytes, tail) = rest.split_at_mut(next - part.base);
        shares.push((part, bytes));
        rest = tail;
    }
    let found: Vec<Result<bool>> = shares
        .into_par_iter()
        .map(|(part, bytes)| {
            if layout.many_merge_frags {
                apply_relocations_dispatch::<false, true, false, false, false, false, false, false>(
                    job,
                    bytes,
                    obj,
                    resolution,
                    layout,
                    src,
                    (),
                    part,
                )
            } else {
                apply_relocations_dispatch::<false, false, false, false, false, false, false, false>(
                    job,
                    bytes,
                    obj,
                    resolution,
                    layout,
                    src,
                    (),
                    part,
                )
            }
        })
        .collect();
    let mut discarded_location = false;
    for result in found {
        discarded_location |= result?;
    }
    if discarded_location {
        preserve_debug_locations(job, dst, obj, layout, src)?;
    }
    Ok(())
}
struct Aarch64Section<'a, 'data, 'link, const BE: bool> {
    job: &'a Job,
    dst: &'a mut [u8],
    obj: &'a ObjectFile<'link>,
    resolution: &'a Resolution<'link>,
    layout: &'a RelocationLayout<'data, 'link>,
    src: &'link [u8],
}
impl<const BE: bool> Visitor for Aarch64Section<'_, '_, '_, BE> {
    type Output = Result<()>;
    fn apply(self, backend: impl Backend) -> Self::Output {
        // Unallocated (debug) sections hold no calls: take the data-only loop.
        if self.obj.sections[self.job.section.section().index()].sh_flags & bald_elf_types::SHF_ALLOC == 0 {
            self.run(bald_veneer_routes::calls::Absolute(backend))
        } else {
            self.run(backend)
        }
    }
}
impl<const BE: bool> Aarch64Section<'_, '_, '_, BE> {
    fn run(self, backend: impl Backend) -> Result<()> {
        apply_relocations_arch::<true, false, false, false, false, false, false, BE>(
            self.job,
            self.dst,
            self.obj,
            self.resolution,
            self.layout,
            self.src,
            backend,
            WHOLE,
        )
    }
}
#[expect(clippy::too_many_arguments, reason = "one section's fixed applier inputs plus its share")]
fn apply_relocations_arch<
    'link,
    const A64: bool,
    const MERGE_FIRST: bool,
    const X86: bool,
    const ARM: bool,
    const SH4: bool,
    const S390: bool,
    const M68K: bool,
    const BE: bool,
>(
    job: &Job,
    dst: &mut [u8],
    obj: &ObjectFile<'link>,
    resolution: &Resolution<'link>,
    layout: &RelocationLayout<'_, 'link>,
    src: &'link [u8],
    backend: impl Backend,
    part: Part,
) -> Result<()> {
    let discarded_location = apply_relocations_dispatch::<A64, MERGE_FIRST, X86, ARM, SH4, S390, M68K, BE>(
        job, dst, obj, resolution, layout, src, backend, part,
    )?;
    if part == WHOLE && discarded_location {
        preserve_debug_locations(job, dst, obj, layout, src)?;
    }
    Ok(())
}
/// The discarded `.debug_loc` entries GNU ld keeps need the whole section.
fn preserve_debug_locations(
    job: &Job,
    dst: &mut [u8],
    obj: &ObjectFile<'_>,
    layout: &RelocationLayout<'_, '_>,
    src: &[u8],
) -> Result<()> {
    let shndx = job.section.section().index();
    if obj.sections[shndx].sh_flags & bald_elf_types::SHF_ALLOC == 0
        && !layout.lld
        && matches!(obj.section_name(&obj.sections[shndx]), b".debug_loc" | b".zdebug_loc")
    {
        let relas = obj.relas_scratch(shndx)?;
        let relas = &relas.view();
        bald_output_debug_relocs::preserve_locations(
            layout,
            src,
            dst,
            relas.iter().filter(|r| r.rtype() != R_X86_64_NONE).map(|r| r.r_offset),
        );
    }
    Ok(())
}
#[expect(clippy::too_many_arguments, reason = "one section's fixed applier inputs plus its share")]
fn apply_relocations_dispatch<
    'link,
    const A64: bool,
    const MERGE_FIRST: bool,
    const X86: bool,
    const ARM: bool,
    const SH4: bool,
    const S390: bool,
    const M68K: bool,
    const BE: bool,
>(
    job: &Job,
    dst: &mut [u8],
    obj: &ObjectFile<'link>,
    resolution: &Resolution<'link>,
    layout: &RelocationLayout<'_, 'link>,
    src: &'link [u8],
    backend: impl Backend,
    part: Part,
) -> Result<bool> {
    if !A64 && !X86 && !ARM && !SH4 && !S390 && !M68K && layout.arch == Arch::X86_64 && layout.report_errors.is_some() {
        return if layout.lld {
            apply_relocations_loop::<A64, MERGE_FIRST, X86, ARM, SH4, S390, M68K, BE, true, true>(
                job, dst, obj, resolution, layout, src, backend, part,
            )
        } else {
            apply_relocations_loop::<A64, MERGE_FIRST, X86, ARM, SH4, S390, M68K, BE, false, true>(
                job, dst, obj, resolution, layout, src, backend, part,
            )
        };
    }
    if !A64 && !X86 && !ARM && !SH4 && !S390 && !M68K && !layout.lld {
        apply_relocations_loop::<A64, MERGE_FIRST, X86, ARM, SH4, S390, M68K, BE, false, false>(
            job, dst, obj, resolution, layout, src, backend, part,
        )
    } else {
        apply_relocations_loop::<A64, MERGE_FIRST, X86, ARM, SH4, S390, M68K, BE, true, false>(
            job, dst, obj, resolution, layout, src, backend, part,
        )
    }
}
#[expect(clippy::too_many_arguments, reason = "one section's fixed applier inputs plus its share")]
fn apply_relocations_loop<
    'link,
    const A64: bool,
    const MERGE_FIRST: bool,
    const X86: bool,
    const ARM: bool,
    const SH4: bool,
    const S390: bool,
    const M68K: bool,
    const BE: bool,
    const LLD_DEBUG: bool,
    const INSPECT: bool,
>(
    job: &Job,
    dst: &mut [u8],
    obj: &ObjectFile<'link>,
    resolution: &Resolution<'link>,
    layout: &RelocationLayout<'_, 'link>,
    src: &'link [u8],
    backend: impl Backend,
    part: Part,
) -> Result<bool> {
    let routes = backend
        .prepare(layout.veneer_route)
        .ok_or_else(|| anyhow::anyhow!("internal error: call-route backend changed during writing"))?;
    let shndx = job.section.section().index();
    let relas = obj.relas_scratch(shndx)?;
    let relas = &relas.view();
    if relas.is_empty() {
        return Ok(false);
    }
    let values = &layout.values[job.section.file().index()];
    let symbol_flags = &layout.symbol_flags[job.section.file().index()][..values.len()];
    let tp = layout.tp_addr as i64;
    let shared_dyn = layout.dynamic.as_ref().filter(|dynamic| dynamic.shared);
    let scalar_pc32 =
        !A64 && !X86 && !ARM && !SH4 && !S390 && !M68K && layout.arch == Arch::X86_64 && shared_dyn.is_none();
    let weak_calls = layout.dynamic.is_some()
        && obj.sections[shndx].sh_flags
            & if ARM || A64 { bald_elf_types::SHF_ALLOC } else { bald_elf_types::SHF_EXECINSTR }
            != 0;
    let branch_routes = layout
        .branch_routes
        .filter(|_| obj.sections[shndx].sh_flags & bald_elf_types::SHF_EXECINSTR != 0)
        .and_then(|routes| routes.lookup());
    let dtp = layout.tls_vaddr as i64;
    let merge_layout = merge::MergeLayout::new(layout, job, obj, resolution);
    let mut merge_state = MergeState::<MERGE_FIRST>::new(job, obj, &merge_layout);
    let section_deletions = layout.deletions.section(job.section);
    let jump_flip = layout.x86_jump_flips.get(&job.section);
    let arm_debug = ARM && obj.sections[shndx].sh_flags & bald_elf_types::SHF_ALLOC == 0;
    let unallocated = obj.sections[shndx].sh_flags & bald_elf_types::SHF_ALLOC == 0;
    let tombstone = if unallocated {
        bald_output_apply_routing::discarded::tombstone(obj, shndx, layout.dead_reloc, layout.lld)
            .map(|value| value as i64)
    } else {
        None
    };
    let tls_offsets = LLD_DEBUG && layout.lld && layout.tls_vaddr != 0;
    let debug_tombstones = if LLD_DEBUG { bald_output_debug_relocs::Tombstones::new(obj, layout, job) } else { None };
    let dtp_relocs = tls::DtpRelocations::new(layout.arch);
    let mut twins = bald_output_apply_routing::KeptTwinCache::new(obj, layout, job);
    let mut discarded_location = false;
    let (mut i, end) = (part.first, relas.len().min(part.end));
    let mut aarch64_plt = (usize::MAX, None);
    let mut decoded = std::mem::MaybeUninit::uninit();
    // Most relocations of an x86-64 debug link are absolute 64-bit words in
    // debug sections against ordinary symbols (Chrome debug: 90M of 122M).
    // Where no special case of the general path applies, such a word is just
    // S + A, written directly; a symbol whose flags or zero value could take
    // another branch still falls through to it.
    let direct_debug_words = MERGE_FIRST
        && !X86
        && layout.arch == Arch::X86_64
        && unallocated
        && !weak_calls
        && section_deletions.is_none()
        && jump_flip.is_none()
        && layout.deletions.is_empty()
        && layout.icf_folded.is_empty();
    const SPECIAL: u8 = bald_input_types::symbol_flags::MERGE
        | bald_input_types::symbol_flags::DISCARDED
        | bald_input_types::symbol_flags::TLS
        | bald_input_types::symbol_flags::DEFERRED
        | bald_input_types::symbol_flags::UNBOUND_IMPORT
        | bald_input_types::symbol_flags::RECOVER_DISCARDED;
    while i < end {
        let mut rela = relas.at_with_scratch(i, &mut decoded);
        i += 1;
        if direct_debug_words && rela.rtype() == R_X86_64_64 {
            let (off, sym_idx) = ((rela.r_offset as usize).wrapping_sub(part.base), rela.sym() as usize);
            if off.checked_add(8).is_some_and(|end| end <= dst.len())
                && let Some(&flags) = symbol_flags.get(sym_idx)
                && flags & SPECIAL == 0
                && !merge_state.cached_symbol(sym_idx)
            {
                let value = values[sym_idx].resolved_value();
                if value != 0 {
                    debug_assert!(
                        debug_tombstones
                            .as_ref()
                            .is_none_or(|debug| debug.value(obj, layout, resolution, job, sym_idx).is_none())
                    );
                    // SAFETY: the field was bounds-checked just above.
                    unsafe { write64_at_off(dst, off, ((value as i64) + rela.r_addend) as u64) };
                    continue;
                }
            }
        }
        if section_deletions.is_some_and(|d| d.erased(rela.r_offset)) {
            continue;
        }
        let rewritten;
        if let Some(flip) = jump_flip.filter(|f| f.offset == rela.r_offset) {
            rewritten =
                bald_elf_abi::Rela { r_offset: rela.r_offset, r_info: flip.target_info, r_addend: flip.target_addend };
            rela = &rewritten;
            let opcode = usize::try_from(flip.offset)?
                .checked_sub(1)
                .ok_or_else(|| anyhow::anyhow!("invalid branch flip offset"))?;
            *dst.get_mut(opcode).ok_or_else(|| anyhow::anyhow!("branch flip outside section"))? ^= 1;
        }
        // A share indexes its own bytes; places and lookups stay section offsets.
        let off = (rela.r_offset as usize).wrapping_sub(part.base);
        let rtype = rela.rtype();
        if off > dst.len() {
            anyhow::bail!(
                "{}: relocation offset {:#x} is outside its {}-byte section",
                obj.name,
                { rela.r_offset },
                dst.len()
            );
        }
        if rtype == R_X86_64_NONE {
            if !layout.lld {
                bald_reloc_recovery::preflight::none(obj, job, layout, (rela.sym() as usize, rela.r_offset))?;
            }
            continue;
        }
        if S390 && !layout.shared && bald_output_apply_s390x::relaxed_call(relas, i - 1) {
            continue;
        }
        let sym_idx = bald_input_types::SymbolId::from_u32(rela.sym()).index();
        if sym_idx >= values.len() {
            bail!("{}: relocation references bad symbol index {sym_idx}", obj.name);
        }
        if let Some(debug) = &debug_tombstones
            && let Some(value) = debug.value(obj, layout, resolution, job, sym_idx)
            && debug.write(rtype, dst, off, value)?
        {
            continue;
        }
        let (mut value, is_merge) = if merge_state.cached_symbol(sym_idx) {
            (0, true)
        } else {
            // SAFETY: the shared symbol-index guard above bounds all three tables.
            unsafe { merge::symbol_value::<MERGE_FIRST>(obj, values, symbol_flags, sym_idx)? }
        };
        let mut a = rela.r_addend;
        if !A64
            && !X86
            && !ARM
            && !SH4
            && !S390
            && !M68K
            && !is_merge
            && !layout.deletions.is_empty()
            && obj.symbols[sym_idx].sym_type() == bald_elf_types::STT_SECTION
            && let Some(section) = obj.sym_real_section(sym_idx)
        {
            let branch = rtype == bald_elf_types::R_X86_64_PLT32
                || (rtype == bald_elf_types::R_X86_64_PC32
                    && obj.sections[shndx].sh_flags & bald_elf_types::SHF_EXECINSTR != 0
                    && off > 0
                    && (matches!(src.get(off - 1), Some(0xe8 | 0xe9))
                        || (off > 1
                            && src.get(off - 2) == Some(&0x0f)
                            && src.get(off - 1).is_some_and(|b| b & 0xf0 == 0x80))));
            // A non-branch PC-relative addend (a jump table's `.LBB - .LJTI`)
            // is no offset into the target: trailing-jump deletion moves no
            // byte inside a kept section, so it stays.
            let pc_relative = matches!(rtype, bald_elf_types::R_X86_64_PC32 | bald_elf_types::R_X86_64_PC64);
            if branch || !pc_relative {
                a = layout.deletions.remap_addend(
                    bald_input_types::InputSectionId::new(job.section.file(), section),
                    obj.symbols[sym_idx].st_value,
                    a,
                    if branch { 4 } else { 0 },
                );
            }
        }
        if value == 0 && !is_merge {
            if symbol_flags[sym_idx] & bald_input_types::symbol_flags::DISCARDED != 0 {
                discarded_location = true;
                if unallocated {
                    if let Some(tombstone) = tombstone {
                        match twins.find(sym_idx, rela.r_offset)? {
                            Some(twin) => value = twin,
                            None if dtp_relocs.write_tombstone(rtype, dst, off, tombstone) => {
                                continue;
                            }
                            None if bald_output_apply_util::discarded_field(
                                layout.arch,
                                layout.lld,
                                rtype,
                                dst,
                                off,
                                tombstone,
                            )? =>
                            {
                                continue;
                            }
                            None if layout.lld && !tls::absolute(layout.arch, rtype) => {}
                            None => a = narrow_tombstone(layout.arch, rtype, tombstone),
                        }
                    }
                } else {
                    if discarded::check(obj, job, layout, sym_idx, rela.r_offset)? {
                        a = 0;
                    }
                }
            } else if bald_output_apply_routing::forced_import_field(obj, resolution, layout, job, sym_idx, rtype) {
                continue;
            }
        }
        if tls_offsets
            && symbol_flags[sym_idx] & bald_input_types::symbol_flags::TLS != 0
            && tls::absolute(layout.arch, rtype)
        {
            value = value.wrapping_sub(tls::tls_base(layout, true, symbol_flags[sym_idx]));
        }
        let mut s = value as i64;
        // Zero-valued weak/imported calls (globals only) use the PLT; address references retain zero.
        if weak_calls
            && s == 0
            && !is_merge
            && sym_idx >= obj.first_global
            && let Some(address) =
                bald_output_apply_routing::weak_call_plt(obj, resolution, layout, job, sym_idx, rtype)
        {
            s = address;
        }
        // A section symbol's merge fragment depends on S+A, not S alone.
        if is_merge {
            // SAFETY: this context is fixed; sym_idx is bounded and is_merge proves its placement.
            let merged = unsafe { merge_state.resolve(job, obj, &merge_layout, sym_idx, a)? };
            if MERGE_FIRST && !X86 && rtype == R_X86_64_32 {
                if off + 4 > dst.len() {
                    return Err(reloc_err(obj, rtype, sym_idx, "has out-of-bounds offset"));
                }
                if merged > u32::MAX as u64 {
                    bald_output_apply_x86_64_errors::range_error::<INSPECT>(
                        layout,
                        obj,
                        rtype,
                        sym_idx,
                        "out of range for R_X86_64_32",
                    )?;
                }
                unsafe {
                    // SAFETY: the relocation dispatch checked the complete written field.
                    write32_at_off(dst, off, merged as u32)
                };
                continue;
            }
            s = merged as i64;
            a = 0;
        }
        // Finish absolute debug words before computing an unused place address.
        if MERGE_FIRST && !X86 && rtype == R_X86_64_64 {
            if off + 8 > dst.len() {
                return Err(reloc_err(obj, rtype, sym_idx, "has out-of-bounds offset"));
            }
            unsafe {
                // SAFETY: the relocation dispatch checked the complete written field.
                write64_at_off(dst, off, (s + a) as u64)
            };
            continue;
        }
        if A64
            && backend.absolute_fields()
            && matches!(rtype, bald_elf_types::R_AARCH64_ABS32 | bald_elf_types::R_AARCH64_ABS64)
        {
            // LLD accepts a signed ABS32/ABS16 value that GNU rejects.
            bald_output_apply_aarch64::apply_with_mode::<BE>(
                dst,
                bald_output_apply_aarch64::ApplyInput {
                    offset: off,
                    rtype,
                    symbol: s,
                    addend: a,
                    place: 0,
                    thread_pointer: 0,
                    shared: false,
                    got_slot: None,
                    got_addr: 0,
                },
                layout.lld,
                &|what| reloc_err(obj, rtype, sym_idx, what),
            )?;
            continue;
        }
        let p = (job.addr + (off + part.base) as u64) as i64;
        if scalar_pc32
            && (rtype == bald_elf_types::R_X86_64_PC32
                || rtype == bald_elf_types::R_X86_64_PLT32 && s != 0 && branch_routes.is_none())
        {
            let field = dst
                .get_mut(off..)
                .and_then(|tail| tail.get_mut(..4))
                .ok_or_else(|| reloc_err(obj, rtype, sym_idx, "has out-of-bounds offset"))?;
            let value = if !INSPECT {
                pc32_value(s, a, p).map_err(|_| reloc_err(obj, rtype, sym_idx, "out of range (target too far)"))?
            } else {
                match pc32_value(s, a, p) {
                    Ok(value) => value,
                    Err(_) => {
                        bald_elf_error_policy::report(
                            layout.report_errors,
                            layout.lld,
                            reloc_err(obj, rtype, sym_idx, "out of range (target too far)"),
                        )?;
                        s.wrapping_add(a).wrapping_sub(p) as u32
                    }
                }
            };
            field.copy_from_slice(&value.to_le_bytes());
            continue;
        }
        if A64
            && shared_dyn.is_some()
            && sym_idx >= obj.first_global
            && matches!(
                rtype,
                bald_elf_types::R_AARCH64_CALL26
                    | bald_elf_types::R_AARCH64_PLT32
                    | bald_elf_types::R_AARCH64_JUMP26
                    | bald_elf_types::R_AARCH64_CONDBR19
                    | bald_elf_types::R_AARCH64_TSTBR14
            )
            && let Some(address) =
                bald_output_apply_routing::aarch64_call_plt(obj, resolution, layout, job, sym_idx, &mut aarch64_plt)
        {
            s = address;
        }
        // Short branches need neither GOT/TLS selection nor veneer routing.
        if A64 && matches!(rtype, bald_elf_types::R_AARCH64_CONDBR19 | bald_elf_types::R_AARCH64_TSTBR14) {
            // Like B/BL, an unresolved weak branch falls through when no
            // PLT entry can bind it. This matches lld's P+4 treatment.
            let unresolved = (s == 0 && sym_idx >= obj.first_global)
                .then(|| {
                    let g = resolution.file_globals[job.section.file().index()][sym_idx - obj.first_global];
                    &resolution.globals[g.index()]
                })
                .filter(|g| g.is_undefined_weak());
            if !layout.lld && unresolved.is_some_and(|g| !g.is_unbound_weak()) {
                return Err(reloc_err(obj, rtype, sym_idx, "conditional branch to undefined symbol not allowed"));
            }
            let displacement =
                if unresolved.is_some() { if layout.lld { 4 } else { 0 } } else { s.wrapping_add(a).wrapping_sub(p) };
            aarch64::short_branch(
                dst,
                off,
                displacement,
                rtype == bald_elf_types::R_AARCH64_CONDBR19,
                layout.lld,
                &|what| reloc_err(obj, rtype, sym_idx, what),
            )?;
            continue;
        }
        // GOTOFF already has its settled S and A; it needs no GOT slot,
        // TLS model or dynamic-word selection. i386 arithmetic wraps at 32 bits.
        if X86 && rtype == bald_elf_types::R_386_GOTOFF {
            let end = off
                .checked_add(4)
                .filter(|&end| end <= dst.len())
                .ok_or_else(|| reloc_err(obj, rtype, sym_idx, "has out-of-bounds offset"))?;
            let value = s.wrapping_add(a).wrapping_sub(layout.got_base as i64) as u32;
            dst[off..end].copy_from_slice(&value.to_le_bytes());
            continue;
        }
        let input = bald_output_apply_arm_site::ApplyInput {
            job,
            obj,
            resolution,
            layout,
            rela,
            shared_dyn,
            off,
            rtype,
            sym_idx,
            symbol: s,
            addend: a,
            place: p,
            thread_pointer: tp,
        };
        if A64 {
            let site = bald_output_apply_types::site::Site {
                job,
                obj,
                resolution,
                layout,
                rela,
                shared_dyn,
                symbol: s,
                addend: a,
            };
            let err = |what: &str| reloc_err(obj, rtype, sym_idx, what);
            // A proven TLS pair or rewritten general-dynamic call consumes the next relocation.
            i += usize::from(bald_output_apply_aarch64_site::apply_site::<BE>(
                dst,
                site,
                &err,
                routes,
                (relas, i - 1, src),
            )?);
            continue;
        }
        if S390 {
            bald_output_apply_s390x::site::apply_site(
                dst,
                bald_output_apply_s390x::site::Site {
                    job,
                    obj,
                    resolution,
                    layout,
                    rela,
                    shared_dyn,
                    offset: off,
                    sym_idx,
                    symbol: s,
                    addend: a,
                    place: p,
                },
                &|what| reloc_err(obj, rtype, sym_idx, what),
            )?;
            continue;
        }
        if M68K {
            let site = bald_output_apply_types::site::Site {
                job,
                obj,
                resolution,
                layout,
                rela,
                shared_dyn,
                symbol: s,
                addend: a,
            };
            let err = |what: &str| reloc_err(obj, rtype, sym_idx, what);
            bald_output_apply_m68k::site::apply_site(dst, site, &err)?;
            continue;
        }
        if SH4 {
            let site = bald_output_apply_types::site::Site {
                job,
                obj,
                resolution,
                layout,
                rela,
                shared_dyn,
                symbol: s,
                addend: a,
            };
            let err = |what: &str| reloc_err(obj, rtype, sym_idx, what);
            bald_output_apply_sh4::site::apply_site::<BE>(dst, site, &err)?;
            continue;
        }
        if ARM {
            // A debug section's words are link-time values nothing loads or
            // relocates again: S + A, with none of the branch, GOT and
            // dynamic analysis an allocated word needs.
            if arm_debug && rtype == bald_elf_types::R_ARM_ABS32 {
                let word = dst
                    .get_mut(off..off + 4)
                    .ok_or_else(|| reloc_err(obj, rtype, sym_idx, "has out-of-bounds offset"))?;
                bald_elf_arm::store::<BE>(word, bald_elf_arm::Field::Word, (s + a) as u32);
                continue;
            }
            if bald_elf_arm::static_base_relative(rtype) {
                bald_output_apply_arm_site::apply_arm_static_base::<BE>(dst, input)?;
            } else {
                bald_output_apply_arm_site::apply_arm::<BE>(dst, input)?;
            }
            continue;
        }
        if X86
            && (rtype == bald_elf_types::R_386_TLS_GD || rtype == bald_elf_types::R_386_TLS_LDM)
            && let Some(tls) =
                bald_output_apply_routing::i386_relaxed_tls(obj, resolution, layout, job, relas, i - 1, src)?
        {
            // As the scan decided; the call's relocation is consumed here.
            if let Some(slot) = tls.initial_exec {
                bald_i386_tls::gd_to_ie(dst, off, tls.call, slot, tls.positive);
            } else if rtype == bald_elf_types::R_386_TLS_GD {
                bald_i386_tls::gd_to_le(dst, off, tls.call, if tls.weak { 0 } else { (s - tp) as i32 });
            } else {
                bald_i386_tls::ld_to_le(dst, off, tls.call, (tp - layout.tls_vaddr as i64) as u32);
            }
            i += 1;
            continue;
        }
        if X86 {
            let site = bald_output_apply_types::site::Site {
                job,
                obj,
                resolution,
                layout,
                rela,
                shared_dyn,
                symbol: s,
                addend: a,
            };
            let err = |what: &str| reloc_err(obj, rtype, sym_idx, what);
            bald_output_apply_i386::site::apply_site(dst, site, &err)?;
            continue;
        }
        if x86_64::apply::<INSPECT>(
            dst,
            x86_64::ApplyInput {
                job,
                obj,
                resolution,
                layout,
                src,
                rela,
                shared_dyn,
                branch_routes,
                off,
                rtype,
                sym_idx,
                symbol: s,
                addend: a,
                place: p,
                thread_pointer: tp,
                dynamic_thread_pointer: dtp,
            },
        )? {
            i += 1;
        }
    }
    Ok(discarded_location)
}
/// writes the value truncated to the field, which a range check would
/// otherwise refuse.
#[cold]
fn narrow_tombstone(arch: Arch, rtype: u32, tombstone: i64) -> i64 {
    let word = arch.is_32bit()
        || arch == Arch::X86_64 && rtype == R_X86_64_32
        || arch.is_aarch64() && rtype == bald_elf_types::R_AARCH64_ABS32
        || arch.is_riscv() && rtype == bald_elf_types::R_RISCV_32;
    if word { i64::from(tombstone as u32) } else { tombstone }
}
