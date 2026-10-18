//! The fused-relocation half of output writing: apply_relocations runs
//! inside each parallel copy job.

mod arch;

use anyhow::{Result, bail};

use bald_elf_types::{Arch, R_X86_64_32, R_X86_64_64, R_X86_64_NONE};
use bald_input_types::ObjectFile;
use bald_output_apply_aarch64 as aarch64;
use bald_output_apply_riscv64 as riscv64;
use bald_output_apply_types::{Job, RelocationLayout};
use bald_output_apply_util::{write32_at_off, write64_at_off};
use bald_output_apply_x86_64 as x86_64;
use bald_resolve_types::Resolution;
use bald_veneer_routes::calls::{Backend, Visitor};

use bald_output_apply_merge::{self as merge, MergeState};

/// Build the "relocation R against `sym` <what>" error. Out of line and cold
/// so the hot loop assembles the arguments only when a relocation fails.
#[cold]
#[inline(never)]
pub(crate) fn reloc_err(obj: &ObjectFile, rtype: u32, sym_idx: usize, what: &str) -> anyhow::Error {
    let name = match Arch::from_machine(obj.e_machine) {
        Some(arch) => bald_elf_reloc_names::rtype_name(arch, rtype),
        None => format!("type {rtype}"),
    };
    anyhow::anyhow!(
        "{}: relocation {} against `{}` {}",
        obj.name,
        name,
        obj.sym_display_name(sym_idx),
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
    apply_section(job, dst, obj, resolution, layout, src)?;
    match layout.unapplied {
        Some(unapplied) => bald_output_apply_routing::unapplied::clear_dynamic_places(
            job, dst, obj, resolution, layout, unapplied,
        ),
        None => Ok(()),
    }
}

fn merge_layout<'a, 'link>(layout: &RelocationLayout<'a, 'link>) -> merge::MergeLayout<'a, 'link> {
    merge::MergeLayout {
        placements: layout.placements,
        merge: layout.merge,
        outsecs: layout.outsecs,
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
    // RISC-V processes a section as a unit (its PC-relative low parts must
    // look up the paired high part), so it takes an entirely separate path.
    if layout.arch.is_riscv() {
        let merge_layout = merge_layout(layout);
        let state = std::cell::OnceCell::new();
        // SAFETY: architecture appliers request only validated merge symbols, in this fixed context.
        let merged = |sym, addend| unsafe {
            state
                .get_or_init(|| {
                    std::cell::RefCell::new(MergeState::<false>::new(job, obj, &merge_layout))
                })
                .borrow_mut()
                .resolve(job, obj, &merge_layout, sym, addend)
        };
        if layout.arch.big_endian() {
            return riscv64::apply_section::<true>(job, dst, obj, resolution, layout, src, merged);
        }
        return riscv64::apply_section::<false>(job, dst, obj, resolution, layout, src, merged);
    }
    // ppc64 applies a section as a unit too: a relaxed TLS call carries a
    // marker and a call relocation of which only the marker may act.
    if layout.arch.is_ppc64() {
        return bald_output_apply_ppc64::apply_section(job, dst, obj, resolution, layout, src);
    }
    // LoongArch relaxation rewrites instruction pairs, so it too walks a
    // section's relocations as one stream; ppc32's big-endian fields and
    // r30-relative forms keep out of the shared loop the same way.
    if layout.arch == Arch::Ppc32 {
        let merge_layout = merge_layout(layout);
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
        let merge_layout = merge_layout(layout);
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
    // SPARC applies a section backwards, as a unit: a relaxed TLS call takes
    // the instruction in its delay slot, which must be final by then.
    if layout.arch == Arch::Sparc64 {
        let merge_layout = merge_layout(layout);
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
    // Monomorphize the per-relocation loop on the architecture, so the arch
    // test runs once per section rather than per relocation and each
    // instantiation's hot loop carries only its own architecture's code.
    // The big-endian forms of aarch64, ARM and SH-4 get their own
    // instantiations (`BE`), so their byte order costs the others nothing.
    if layout.arch == Arch::Aarch64 {
        layout.veneer_route.visit(Aarch64Section::<false> {
            job,
            dst,
            obj,
            resolution,
            layout,
            src,
        })
    } else if layout.arch == Arch::Aarch64Be {
        layout.veneer_route.visit(Aarch64Section::<true> {
            job,
            dst,
            obj,
            resolution,
            layout,
            src,
        })
    } else if layout.arch == Arch::Sh4 {
        // Never the merge-first loop: its shortcuts are x86-64 type numbers,
        // and R_X86_64_64 is R_SH_DIR32.
        apply_relocations_arch::<false, false, false, false, true, false, false, false>(
            job,
            dst,
            obj,
            resolution,
            layout,
            src,
            (),
        )
    } else if layout.arch == Arch::Sh4Be {
        apply_relocations_arch::<false, false, false, false, true, false, false, true>(
            job,
            dst,
            obj,
            resolution,
            layout,
            src,
            (),
        )
    } else if layout.arch == Arch::S390x {
        apply_relocations_arch::<false, false, false, false, false, true, false, false>(
            job,
            dst,
            obj,
            resolution,
            layout,
            src,
            (),
        )
    } else if layout.arch == Arch::M68k {
        // Not the merge-first loop either: R_X86_64_32 is R_68K_GOT32O.
        apply_relocations_arch::<false, false, false, false, false, false, true, false>(
            job,
            dst,
            obj,
            resolution,
            layout,
            src,
            (),
        )
    } else if layout.arch == Arch::Arm {
        apply_relocations_arch::<false, false, false, true, false, false, false, false>(
            job,
            dst,
            obj,
            resolution,
            layout,
            src,
            (),
        )
    } else if layout.arch == Arch::ArmBe {
        apply_relocations_arch::<false, false, false, true, false, false, false, true>(
            job,
            dst,
            obj,
            resolution,
            layout,
            src,
            (),
        )
    } else if layout.arch == Arch::X86 {
        // i386 shares this loop's prologue — symbol values, merge fragments,
        // deferred-value checks are all class-independent — and differs only
        // in the arithmetic at the end.
        if layout.many_merge_frags {
            apply_relocations_arch::<false, true, true, false, false, false, false, false>(
                job,
                dst,
                obj,
                resolution,
                layout,
                src,
                (),
            )
        } else {
            apply_relocations_arch::<false, false, true, false, false, false, false, false>(
                job,
                dst,
                obj,
                resolution,
                layout,
                src,
                (),
            )
        }
    } else if layout.many_merge_frags {
        apply_relocations_arch::<false, true, false, false, false, false, false, false>(
            job,
            dst,
            obj,
            resolution,
            layout,
            src,
            (),
        )
    } else {
        apply_relocations_arch::<false, false, false, false, false, false, false, false>(
            job,
            dst,
            obj,
            resolution,
            layout,
            src,
            (),
        )
    }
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
        if backend.compact_absolute()
            && self.obj.sections[self.job.section.section().index()].sh_flags
                & bald_elf_types::SHF_ALLOC
                == 0
        {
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
        )
    }
}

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
) -> Result<()> {
    let routes = backend.prepare(layout.veneer_route).ok_or_else(|| {
        anyhow::anyhow!("internal error: call-route backend changed during writing")
    })?;
    let shndx = job.section.section().index();
    // Debug sections' CREL tables decode into a reused buffer here.
    let relas = obj.relas_scratch(shndx)?;
    let relas = &*relas;
    let values = &layout.values[job.section.file().index()];
    // Resliced to `values.len()` (equal by construction) so the shared
    // `sym_idx < values.len()` guard also elides this table's bounds check.
    let merge_sym = &layout.merge_sym[job.section.file().index()][..values.len()];
    let tp = layout.tp_addr as i64;
    // PLT routing applies only when emitting a shared library; hoist the
    // Option + flag probe out of the per-relocation PC32/PLT32 arm.
    let shared_dyn = layout.dynamic.as_ref().filter(|dynamic| dynamic.shared);
    // Calls to undefined weak functions route through a PLT entry only in a
    // dynamic executable, and only code makes calls: decide once per job so
    // the value-0 relocations every debug section is full of never pay the
    // out-of-line routing probe.
    let weak_calls = layout
        .dynamic
        .as_ref()
        .is_some_and(|dynamic| !dynamic.shared)
        && obj.sections[shndx].sh_flags & bald_elf_types::SHF_EXECINSTR != 0;
    // DTP (what __tls_get_addr would return for offset 0) is the start of
    // the TLS block; our LD→LE rewrite materializes exactly that in %rax.
    let dtp = layout.tls_vaddr as i64;
    let merge_layout = merge_layout(layout);

    let mut merge_state = MergeState::<MERGE_FIRST>::new(job, obj, &merge_layout);
    let section_deletions = layout.deletions.section(job.section);
    let jump_flip = layout.x86_jump_flips.get(&job.section);
    let arm_debug = ARM && obj.sections[shndx].sh_flags & bald_elf_types::SHF_ALLOC == 0;
    // ld clears a non-allocated section's references to discarded
    // sections, to 1 in `.debug_ranges` and DWARF 4 `.debug_loc` (as lld
    // does) so a range or location list does not end early at a 0,0 pair.
    // lld's `-z dead-reloc-in-nonalloc=GLOB=VALUE` chooses the value
    // instead, the last rule matching the section's name.
    let unallocated = obj.sections[shndx].sh_flags & bald_elf_types::SHF_ALLOC == 0;
    let tombstone = if unallocated {
        let name = obj.section_name(&obj.sections[shndx]);
        let rule = (layout.dead_reloc.iter().rev())
            .find(|(glob, _)| bald_symbol_pattern::matches_glob(glob, name));
        match rule {
            Some(&(_, value)) => value as i64,
            None => i64::from(matches!(name, b".debug_ranges" | b".debug_loc")),
        }
    } else {
        0
    };
    let file_placements = &*layout.placements[job.section.file().index()];
    let mut i = 0;
    let mut aarch64_plt = (usize::MAX, None);
    // Keep the symbol bounds check: parsing does not validate indices for
    // non-allocated relocation targets such as DWARF. Skip NONE relocations
    // before symbol checks, since their symbol fields need not resolve.
    // Rejected performance experiments are recorded in docs/performance-notes.md.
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
        // Parsing bounds allocated targets' offsets; this bounds the rest, so
        // the width checks below (`off + 8 > len`) cannot wrap.
        if off > dst.len() {
            anyhow::bail!(
                "{}: relocation offset {:#x} is outside its {}-byte section",
                obj.name,
                { rela.r_offset },
                dst.len()
            );
        }
        // R_X86_64_NONE and R_386_NONE are both zero.
        if rtype == R_X86_64_NONE {
            continue;
        }
        // A relaxed s390x TLS call's `__tls_get_offset` may have no value.
        if S390 && !layout.shared && bald_output_apply_s390x::relaxed_call(relas, i - 1) {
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
        let (mut value, is_merge) =
            // SAFETY: the shared symbol-index guard above bounds all three tables.
            unsafe { merge::symbol_value::<MERGE_FIRST>(obj, values, merge_sym, sym_idx)? };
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
            a = layout.deletions.remap_addend(
                bald_input_types::InputSectionId::new(job.section.file(), section),
                obj.symbols[sym_idx].st_value,
                a,
                if branch { 4 } else { 0 },
            );
        }
        if value == 0
            && !is_merge
            && (obj
                .sym_real_section(sym_idx)
                .and_then(|section| file_placements.get(section.index()))
                .is_some_and(|p| p.out_sec == bald_layout_placement::DROPPED)
                || (sym_idx >= obj.first_global && {
                    let id = resolution.file_globals[job.section.file().index()]
                        [sym_idx - obj.first_global];
                    matches!(
                        resolution.globals[id.index()].def,
                        bald_resolve_types::Definition::DiscardedCommon { .. }
                    )
                }))
        {
            if unallocated {
                match bald_output_apply_routing::kept_twin(obj, layout, job, sym_idx) {
                    Some(twin) => value = twin,
                    None => a = narrow_tombstone(layout.arch, rtype, tombstone),
                }
            } else {
                bald_output_apply_routing::discarded_target(obj, shndx, sym_idx, rela.r_offset)?;
            }
        }
        let mut s = value as i64;
        // A call to an undefined weak symbol the loader may still bind goes
        // through its PLT entry; only such a symbol has value 0 and an entry.
        if weak_calls
            && s == 0
            && !is_merge
            && let Some(address) = bald_output_apply_routing::weak_call_plt(
                obj, resolution, layout, job, sym_idx, rtype,
            )
        {
            s = address;
        }
        // Section-symbol references into SHF_MERGE sections: the addend
        // selects a fragment whose output position is independent of its
        // neighbors, so S+A must be mapped as a unit. (Named symbols in
        // merge sections identify their fragment via st_value and are
        // already mapped in the precomputed value table; gas preserves them
        // for exactly this reason.) The predicate is precomputed per symbol
        // (`merge_sym`) so this common-case test is a single indexed load.
        if is_merge {
            // SAFETY: this context is fixed; sym_idx is bounded and is_merge proves its placement.
            let merged = unsafe { merge_state.resolve(job, obj, &merge_layout, sym_idx, a)? };
            // Debug-heavy merge jobs are almost entirely absolute 32-bit
            // references (W10: 98.8%). Finish that dominant arm here instead
            // of re-entering the generic PC calculation and relocation match.
            // These shortcuts are x86-64 type numbers: on i386, 1 and 10
            // are R_386_32 and R_386_GOTPC, which take the generic path.
            if MERGE_FIRST && !X86 && rtype == R_X86_64_32 {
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
                unsafe {
                    // SAFETY: the relocation dispatch checked the complete written field.
                    write32_at_off(dst, off, merged as u32)
                };
                continue;
            }
            s = merged as i64;
            a = 0;
        }
        // The other common absolute debug relocation is 64-bit. It has no
        // range check, so the merge-heavy loop can finish it before computing
        // an unused place address and entering the generic relocation match.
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
        // All symbol, merge and discarded-target checks above still apply.
        // Absolute fields need no GOT/TLS/branch-site setup; use the same
        // arithmetic and bounds/range checks as the complete AArch64 applier.
        if A64
            && backend.absolute_fields()
            && matches!(
                rtype,
                bald_elf_types::R_AARCH64_ABS32 | bald_elf_types::R_AARCH64_ABS64
            )
        {
            bald_output_apply_aarch64::apply::<BE>(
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
                &|what| reloc_err(obj, rtype, sym_idx, what),
            )?;
            continue;
        }
        let p = (job.addr + off as u64) as i64;
        if A64
            && shared_dyn.is_some()
            && sym_idx >= obj.first_global
            && matches!(
                rtype,
                bald_elf_types::R_AARCH64_CALL26
                    | bald_elf_types::R_AARCH64_JUMP26
                    | bald_elf_types::R_AARCH64_CONDBR19
                    | bald_elf_types::R_AARCH64_TSTBR14
            )
            && let Some(address) = bald_output_apply_routing::aarch64_call_plt(
                obj,
                resolution,
                layout,
                job,
                sym_idx,
                &mut aarch64_plt,
            )
        {
            s = address;
        }
        // Short branches need neither GOT/TLS selection nor veneer routing.
        if A64
            && matches!(
                rtype,
                bald_elf_types::R_AARCH64_CONDBR19 | bald_elf_types::R_AARCH64_TSTBR14
            )
        {
            // Like B/BL, an unresolved weak branch falls through when no
            // PLT entry can bind it. This matches lld's P+4 treatment.
            let displacement = if s == 0
                && bald_output_apply_routing::undefined_weak(obj, resolution, job, sym_idx)
                    .is_some()
            {
                4
            } else {
                s.wrapping_add(a).wrapping_sub(p)
            };
            aarch64::short_branch(
                dst,
                off,
                displacement,
                rtype == bald_elf_types::R_AARCH64_CONDBR19,
                &|what| reloc_err(obj, rtype, sym_idx, what),
            )?;
            continue;
        }
        // The generic per-architecture appliers' view of this relocation.
        let input = arch::ApplyInput {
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
            // A rewritten general-dynamic call's relocation is consumed.
            i += usize::from(bald_output_apply_aarch64_site::apply_site::<BE>(
                dst, site, &err, routes,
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
            arch::apply_arm::<BE>(dst, input)?;
            continue;
        }

        if X86
            && (rtype == bald_elf_types::R_386_TLS_GD || rtype == bald_elf_types::R_386_TLS_LDM)
            && !layout.shared
            && let Some(call) = bald_output_apply_routing::i386_relaxed_tls(
                obj,
                resolution,
                layout,
                job,
                relas,
                i - 1,
                src,
            )
        {
            // The scan made the same decision and left out the slot and the
            // call's symbol; the call's relocation is consumed here.
            if rtype == bald_elf_types::R_386_TLS_GD {
                bald_i386_tls::gd_to_le(dst, off, call, (s - tp) as i32);
            } else {
                let block = (tp - layout.tls_vaddr as i64) as u32;
                bald_i386_tls::ld_to_le(dst, off, call, block);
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

/// A `-z dead-reloc-in-nonalloc` value as a 32-bit word holds it: lld
/// writes the value truncated to the field, which a range check would
/// otherwise refuse.
#[cold]
fn narrow_tombstone(arch: Arch, rtype: u32, tombstone: i64) -> i64 {
    let word = arch.is_32bit()
        || arch == Arch::X86_64 && rtype == R_X86_64_32
        || arch.is_aarch64() && rtype == bald_elf_types::R_AARCH64_ABS32
        || arch.is_riscv() && rtype == bald_elf_types::R_RISCV_32;
    if word {
        i64::from(tombstone as u32)
    } else {
        tombstone
    }
}
