//! The fused-relocation half of output writing: apply_relocations runs
//! inside each parallel copy job.

use bald_output_apply_i386 as i386;

mod arch;
mod merge;

use anyhow::{Result, bail};

use bald_elf::{
    Arch, EM_386, R_X86_64_32, R_X86_64_64, R_X86_64_NONE, rtype_name, rtype_name_i386,
};
use bald_input_types::ObjectFile;
use bald_output_apply_aarch64 as aarch64;
use bald_output_apply_riscv64 as riscv64;
use bald_output_apply_types::{Job, RelocationLayout};
use bald_output_apply_util::{write32_at_off, write64_at_off};
use bald_output_apply_x86_64 as x86_64;
use bald_resolve_types::Resolution;

use merge::MergeState;

/// Build the "relocation R against `sym` <what>" error. Kept out of line and
/// cold so the per-relocation hot loop never materializes a capturing closure
/// just to have an error builder on hand — the arguments are assembled only
/// when a relocation actually fails.
#[cold]
#[inline(never)]
pub(crate) fn reloc_err(obj: &ObjectFile, rtype: u32, sym_idx: usize, what: &str) -> anyhow::Error {
    // The two x86 targets share their relocation NUMBERS and share none of
    // their meanings, so the name comes from the object's own machine.
    let name = if obj.e_machine == EM_386 {
        rtype_name_i386(rtype)
    } else {
        rtype_name(rtype)
    };
    anyhow::anyhow!(
        "{}: relocation {} against `{}` {}",
        obj.name,
        name,
        String::from_utf8_lossy(obj.sym_name(&obj.symbols[sym_idx])),
        what
    )
}

/// `src` is the section's pristine input bytes (the caller already has them
/// for the copy, so fetching again here would double the `section_bytes`
/// calls). Relaxation decisions must look at these, not output bytes that
/// other relocations may have touched.
pub fn apply_relocations<'link>(
    job: &Job,
    dst: &mut [u8],
    obj: &ObjectFile<'link>,
    resolution: &Resolution<'link>,
    layout: &RelocationLayout<'_, 'link>,
    src: &'link [u8],
) -> Result<()> {
    // riscv64 processes a section as a unit (its PC-relative low parts must
    // look up the paired high part), so it takes an entirely separate path.
    if layout.arch == Arch::Riscv64 {
        return riscv64::apply_section(job, dst, obj, resolution, layout, src);
    }
    // Monomorphize the per-relocation loop on the architecture: the arch
    // test ran once per relocation (half a million wasted tests on a large
    // link), and the compile-time split also drops the entire aarch64
    // block out of the x86-64 instantiation's hot loop.
    if layout.arch == Arch::Aarch64 {
        apply_relocations_arch::<true, false, false>(job, dst, obj, resolution, layout, src)
    } else if layout.arch == Arch::X86 {
        // i386 shares this loop's prologue — symbol values, merge fragments,
        // deferred-value checks are all class-independent — and differs only
        // in the arithmetic at the end.
        if layout.many_merge_frags {
            apply_relocations_arch::<false, true, true>(job, dst, obj, resolution, layout, src)
        } else {
            apply_relocations_arch::<false, false, true>(job, dst, obj, resolution, layout, src)
        }
    } else if layout.many_merge_frags {
        apply_relocations_arch::<false, true, false>(job, dst, obj, resolution, layout, src)
    } else {
        apply_relocations_arch::<false, false, false>(job, dst, obj, resolution, layout, src)
    }
}

fn apply_relocations_arch<'link, const A64: bool, const MERGE_FIRST: bool, const X86: bool>(
    job: &Job,
    dst: &mut [u8],
    obj: &ObjectFile<'link>,
    resolution: &Resolution<'link>,
    layout: &RelocationLayout<'_, 'link>,
    src: &'link [u8],
) -> Result<()> {
    let shndx = job.section.section().index();
    let relas = obj.relas_for(shndx)?;
    let values = &layout.values[job.section.file().index()];
    // Resliced to `values.len()` (equal by construction) so the shared
    // `sym_idx < values.len()` guard also elides this table's bounds check.
    let merge_sym = &layout.merge_sym[job.section.file().index()][..values.len()];
    let tp = layout.tp_addr as i64;
    // PLT routing applies only when emitting a shared library; hoist the
    // Option + flag probe out of the per-relocation PC32/PLT32 arm.
    let shared_dyn = layout.dynamic.as_ref().filter(|dynamic| dynamic.shared);
    // DTP (what __tls_get_addr would return for offset 0) is the start of
    // the TLS block; our LD→LE rewrite materializes exactly that in %rax.
    let dtp = layout.tls_vaddr as i64;
    let merge_layout = merge::MergeLayout {
        placements: layout.placements,
        merge: layout.merge,
        outsecs: layout.outsecs,
    };

    let mut merge_state = MergeState::new();
    let section_deletions = layout.deletions.section(job.section);
    let jump_flip = layout.x86_jump_flips.get(&job.section);
    let mut i = 0;
    // Four things were tried in this loop and none paid. Recorded with their
    // measurements so the next person spends the time elsewhere.
    //
    // 1. SOFTWARE PREFETCH of `relas[i + 16]`. These entries are the largest
    //    single source of LL read misses in the link (12.2 MB, walked once by
    //    the layout scan and again here). Paired A/B, n=25, on the write-phase
    //    timer: W6 write 0.970 with the untouched `layout` control at 0.960;
    //    W10 write 1.034, control 1.032. The stream is sequential, which the
    //    hardware prefetcher already covers.
    //
    // 2. CARRYING THE SECTION BYTES in `Job` so the copy loop stops calling
    //    `section_bytes`, whose `sh_type`/`sh_offset` reads are ~150k LL
    //    misses here, 100% capacity. It works — those lines halve — but `Job`
    //    grows 32 -> 48 bytes and the array is walked three times plus
    //    scattered-written once: LL reads -63,011, LL writes +63,790, net
    //    LLd +779 on a 6.56M baseline. Byte-identical, and a wash.
    //
    // 3. A PER-SYMBOL RESOLUTION CACHE, as wild keeps (`RelocationCache`).
    //    The access pattern invites it: consecutive relocations name the same
    //    symbol 66.5% of the time on a ripgrep link, 73.8% on a debug Rust one
    //    (14.1% on the mold self-link). But `values` and `merge_sym` are dense
    //    per-file arrays small enough to sit in L1, so the cache trades two
    //    cheap hits for a data-dependent branch: ripgrep instructions +0.53%
    //    with L1D stalls -2.2%, W10 instructions +0.16% with L1D stalls +3.7%
    //    and cycles +2.0%. It loses hardest on the workload with the highest
    //    hit rate. wild needs the cache because its resolution path is dearer;
    //    bald's is already an array index.
    //
    // 4. HOISTING THE PC32/PLT32 ARM ahead of the `match` — those are 96% of
    //    a C/C++ link's relocations. LLVM already compiles the shared arm
    //    optimally: measured with `--tool=cachegrind --branch-sim=yes`,
    //    mispredicts 2,925,251 before against 2,925,378 after, I refs
    //    505,608,455 against 505,607,300.
    //
    // That run also shows there is no branch hotspot here: the link
    // mispredicts 2.93M of 95.4M branches, and only 402k are indirect (at a
    // 15.3% rate). The other 2.52M are conditional branches at 2.7% —
    // diffuse across the program, not concentrated in this dispatch.
    //
    // Three more were considered against a W10 profile (1,675,532
    // relocations, ~72 Ir each, 22% of the link) and closed without being
    // built. The first is a soundness trap and the reason lives in another
    // crate, so it is repeated here.
    //
    // 5. REPLACING THE `sym_idx >= values.len()` GUARD with `get_unchecked`,
    //    on the theory that parse already validated symbol indices. It does
    //    NOT, and this guard is load-bearing. `ObjectFile::parse_impl`
    //    validates indices ONLY for relocations whose target has SHF_ALLOC;
    //    non-alloc targets — the DWARF flood, 88% of all relocations on a -g
    //    C++ link — are deliberately exempt precisely because this function,
    //    gc's `target_of` and the -r rewriter each check per relocation.
    //    Validating them eagerly at parse was measured at ~1M instructions
    //    and ~65k cache misses per link and rejected. Removing the check
    //    here would make 88% of relocations an unchecked index. Worth 2 Ir
    //    per relocation (0.62% of W10) and not available.
    //
    // 6. FOLDING `R_X86_64_NONE` INTO THE MATCH to drop the pre-test (also
    //    0.62%). The match's fallback bails on unknown types, so NONE needs
    //    an explicit arm — but reaching it means first running the symbol
    //    bounds check and the deferred-undefined test, so a NONE relocation
    //    naming a deferred symbol would start failing links that link today.
    //    The early `continue` is what makes NONE cost nothing but the test.
    //
    // 7. TIGHTENING `FRAG_BUCKET_SHIFT` to shorten the merge-fragment walk
    //    (`map_offset_prepared`'s scan is 1.63% of W10, average 3 steps).
    //    Swept 4..8 across W5/W6/W8/W10 rather than guessed: 6 is W10's true
    //    minimum with both neighbours 0.4-0.6% worse, and no other value wins
    //    anywhere by more than 0.29%. The table is at `FRAG_BUCKET_SHIFT`.
    //    Closed — the constant is already right.
    while i < relas.len() {
        let mut rela = if MERGE_FIRST {
            // SAFETY: the loop condition proves `i < relas.len()`.
            unsafe { relas.get_unchecked(i) }
        } else {
            &relas[i]
        };
        i += 1;
        if section_deletions.is_some_and(|d| d.erased(rela.r_offset)) {
            continue;
        }
        let rewritten;
        if let Some(flip) = jump_flip.filter(|f| f.offset == rela.r_offset) {
            rewritten = bald_elf_abi::Rela {
                r_offset: rela.r_offset,
                r_info: flip.target_info,
                r_addend: flip.target_addend,
            };
            rela = &rewritten;
            let opcode = usize::try_from(flip.offset)?
                .checked_sub(1)
                .ok_or_else(|| anyhow::anyhow!("invalid branch flip offset"))?;
            *dst.get_mut(opcode)
                .ok_or_else(|| anyhow::anyhow!("branch flip outside section"))? ^= 1;
        }
        let off = rela.r_offset as usize;
        let rtype = rela.rtype();
        // R_X86_64_NONE and R_386_NONE are both zero.
        if rtype == R_X86_64_NONE {
            continue;
        }
        let sym_idx = bald_input_types::SymbolId::from_u32(rela.sym()).index();
        // Guard against `values.len()` (== `obj.symbols.len()` by construction).
        // `merge_sym` was resliced to the same length above, so this one check
        // also dominates both indexed loads below.
        if sym_idx >= values.len() {
            bail!(
                "{}: relocation references bad symbol index {sym_idx}",
                obj.name
            );
        }
        // On debug-heavy links most relocations name a merge-section symbol,
        // whose ordinary precomputed value is unused: S+A must be replaced by
        // a fragment-map lookup. Select that load order once per job. Ordinary
        // links retain the value-first loop; the large-fragment loop avoids a
        // value load and its deferred-value check on the merge-majority path.
        let (value, is_merge) =
            merge::symbol_value::<MERGE_FIRST>(obj, values, merge_sym, sym_idx)?;
        let mut a = rela.r_addend;
        if !A64
            && !X86
            && !is_merge
            && !layout.deletions.is_empty()
            && obj.symbols[sym_idx].sym_type() == bald_elf::STT_SECTION
            && let Some(section) = obj.sym_real_section(sym_idx)
        {
            let branch = rtype == bald_elf::R_X86_64_PLT32
                || (rtype == bald_elf::R_X86_64_PC32
                    && obj.sections[shndx].sh_flags & bald_elf::SHF_EXECINSTR != 0
                    && off > 0
                    && (matches!(src.get(off - 1), Some(0xe8 | 0xe9))
                        || (off > 1
                            && src.get(off - 2) == Some(&0x0f)
                            && src.get(off - 1).is_some_and(|b| b & 0xf0 == 0x80))));
            a = layout.deletions.remap_addend(
                bald_input_types::InputSectionId::new(job.section.file(), section),
                obj.symbols[sym_idx].st_value,
                a,
                if branch { 4 } else { 0 },
            );
        }
        let mut s = value as i64;
        // Section-symbol references into SHF_MERGE sections: the addend
        // selects a fragment whose output position is independent of its
        // neighbors, so S+A must be mapped as a unit. (Named symbols in
        // merge sections identify their fragment via st_value and are
        // already mapped in the precomputed value table; gas preserves them
        // for exactly this reason.) The predicate is precomputed per symbol
        // (`merge_sym`) so this common-case test is a single indexed load.
        if is_merge {
            let merged = merge_state.resolve::<MERGE_FIRST>(job, obj, &merge_layout, sym_idx, a)?;
            // Debug-heavy merge jobs are almost entirely absolute 32-bit
            // references (W10: 98.8%). Finish that dominant arm here instead
            // of re-entering the generic PC calculation and relocation match.
            if MERGE_FIRST && rtype == R_X86_64_32 {
                if off + 4 > dst.len() {
                    return Err(reloc_err(obj, rtype, sym_idx, "has out-of-bounds offset"));
                }
                if merged > u32::MAX as u64 {
                    return Err(reloc_err(
                        obj,
                        rtype,
                        sym_idx,
                        "out of range for R_X86_64_32",
                    ));
                }
                write32_at_off(dst, off, merged as u32);
                continue;
            }
            s = merged as i64;
            a = 0;
        }
        // The other common absolute debug relocation is 64-bit. It has no
        // range check, so the merge-heavy loop can finish it before computing
        // an unused place address and entering the generic relocation match.
        if MERGE_FIRST && rtype == R_X86_64_64 {
            if off + 8 > dst.len() {
                return Err(reloc_err(obj, rtype, sym_idx, "has out-of-bounds offset"));
            }
            write64_at_off(dst, off, (s + a) as u64);
            continue;
        }
        let p = (job.addr + off as u64) as i64;

        if A64 {
            arch::apply_aarch64(
                dst,
                arch::ApplyInput {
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
                },
            )?;
            continue;
        }

        if X86 {
            arch::apply_i386(
                dst,
                arch::ApplyInput {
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
                },
            )?;
            continue;
        }

        if x86_64::apply(
            dst,
            x86_64::ApplyInput {
                job,
                obj,
                resolution,
                layout,
                src,
                rela,
                shared_dyn,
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
    Ok(())
}
