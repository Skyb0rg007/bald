//! Relocation classification and the per-file relocation scan: relaxation
//! decisions (GOTPCREL, TLS GD/LD/DESC), preemptibility-aware target
//! predicates, and GOT/IPLT/import demand collection. Shared by the layout
//! and output crates so the counting and apply passes agree exactly.

use anyhow::{Result, bail};
use bald_elf::{Arch, STT_GNU_IFUNC};
use bald_input_types::{FileRef, GlobalId, ObjectFile, SectionRelocationId};
use bald_layout_merge_types::OutputSection;
use bald_layout_types::{GlobalSet, GotEntry, GotTable, GotTarget, Placement};
use bald_reloc_scan::{
    GF_BASE_REL, GF_DYNAMIC, GF_IFUNC, GF_INTERPOSABLE, GF_RELAXABLE, ScanContext, ScanResult,
    scan_file_aarch64, scan_file_i386, scan_file_riscv64, target_of,
};
use bald_reloc_scan_x86_64::scan_file_x86_64;
use bald_resolve_types::{Definition, Resolution};

#[derive(Clone, Copy)]
pub struct BaseRelativeDynamic<'a> {
    pub preemptible: &'a GlobalSet,
    pub shared: bool,
    pub plt_map: &'a rustc_hash::FxHashMap<GlobalId, u32>,
    pub copies: &'a [(GlobalId, u64)],
}
/// Build the per-global flag array used by relocation scanning.
pub fn build_global_flags(
    files: &[FileRef],
    resolution: &Resolution,
    preemptible: &GlobalSet,
    // Is there a runtime loader that could still bind an undefined symbol?
    // True for a shared library and for an executable linked against one;
    // false for a static link and a static PIE, which relocate themselves
    // and have nobody to ask.
    loader_present: bool,
) -> Vec<u8> {
    use rayon::prelude::*;
    resolution
        .globals
        .par_iter()
        .enumerate()
        .map(|(g, glob)| {
            let preempt = preemptible.contains(&GlobalId::from_usize(g));
            let mut f = 0u8;
            match glob.def {
                Definition::Dynamic { .. } => f |= GF_DYNAMIC,
                Definition::Section(r) => {
                    let s = &files[r.file.index()].symbols[r.sym.index()];
                    if !s.is_abs() {
                        f |= GF_BASE_REL;
                    }
                    if s.sym_type() == STT_GNU_IFUNC {
                        f |= GF_IFUNC;
                    }
                    if !preempt {
                        f |= GF_RELAXABLE;
                    }
                }
                Definition::Common { .. } | Definition::LinkerDefined => {
                    f |= GF_BASE_REL;
                    if !preempt {
                        f |= GF_RELAXABLE;
                    }
                }
                // A weak undefined symbol is not nothing: with a loader in
                // the picture some other object may define it, which is how
                // `__gmon_start__` and the `_ITM_*` hooks work. Resolving it
                // to zero at link time and dropping it from .dynsym made
                // those hooks permanently unbindable — a preloaded definition
                // was ignored where GNU ld's output called it.
                // Hidden/protected/internal weak undefineds are locally bound
                // to zero. Only a default-visible weak name can be supplied
                // by the process-wide dynamic scope.
                Definition::WeakUndef if loader_present && glob.visibility() == 0 => {
                    f |= GF_INTERPOSABLE
                }
                Definition::Absolute(_) | Definition::WeakUndef | Definition::DeferredUndef => {}
            }
            if f & GF_DYNAMIC != 0 || preempt {
                f |= GF_INTERPOSABLE;
            }
            f
        })
        .collect()
}

/// Per-file relocation scan: validate relocation types, validate TLS
/// sequences we will relax, and collect GOT and IPLT needs.
/// Does this global's resolved value slide with the image base? Decides
/// R_X86_64_RELATIVE emission in PIE — must give identical answers in the
/// scan (counting) and apply (emitting) passes.
pub fn base_relative_global(
    files: &[FileRef],
    resolution: &Resolution,
    dynamic: Option<BaseRelativeDynamic<'_>>,
    gidx: GlobalId,
) -> bool {
    // A preemptible export's address is chosen by the loader (it may be
    // interposed): a symbolic dynamic relocation binds it, never RELATIVE.
    if dynamic.is_some_and(|d| d.preemptible.contains(&gidx)) {
        return false;
    }
    match resolution.globals[gidx.index()].def {
        Definition::Section(r) => !files[r.file.index()].symbols[r.sym.index()].is_abs(),
        Definition::Common { .. } | Definition::LinkerDefined => true,
        // An absolute --defsym value is fixed, like SHN_ABS: not base-relative.
        Definition::Absolute(_) => false,
        Definition::WeakUndef | Definition::DeferredUndef => false,
        // Canonical PLT and COPY addresses are image-relative; GLOB_DAT
        // slots are loader-filled instead. In a shared library an import is
        // never baked in as a canonical address — a 64-bit reference becomes a
        // symbolic dynamic relocation so pointer equality holds process-wide.
        Definition::Dynamic { .. } => dynamic.is_some_and(|d| {
            !d.shared && (d.plt_map.contains_key(&gidx) || d.copies.iter().any(|(g, _)| *g == gidx))
        }),
    }
}

/// Same question for an arbitrary relocation target symbol.
pub fn base_relative_target(
    files: &[FileRef],
    file_idx: u32,
    obj: &ObjectFile,
    resolution: &Resolution,
    dynamic: Option<BaseRelativeDynamic<'_>>,
    sym_idx: u32,
) -> bool {
    let i = sym_idx as usize;
    if i >= obj.symbols.len() {
        return false;
    }
    if i >= obj.first_global {
        let gidx = resolution.file_globals[file_idx as usize][i - obj.first_global];
        base_relative_global(files, resolution, dynamic, gidx)
    } else {
        let sym = &obj.symbols[i];
        !sym.is_undef() && !sym.is_abs()
    }
}

/// `base_relative_target` using the final dense global flags produced after
/// dynamic layout settled canonical PLT/COPY and preemption decisions.
#[inline]
pub fn base_relative_target_cached(
    file_idx: u32,
    obj: &ObjectFile,
    resolution: &Resolution,
    global_flags: &[u8],
    sym_idx: u32,
) -> bool {
    let i = sym_idx as usize;
    if i >= obj.symbols.len() {
        return false;
    }
    if i >= obj.first_global {
        let gidx = resolution.file_globals[file_idx as usize][i - obj.first_global];
        global_flags[gidx.index()] & GF_BASE_REL != 0
    } else {
        let sym = &obj.symbols[i];
        !sym.is_undef() && !sym.is_abs()
    }
}

/// May a GOTPCREL reference to this symbol be relaxed to `lea`/direct? Only
/// when the target has a concrete link-time address. Undefined-weak symbols
/// (value 0, guarded by `test;je` in the caller) must keep the GOT slot: a
/// relaxed `lea` would compute base+0 in a PIE, not 0, defeating the guard.
/// Imports and preemptible exports keep the slot too (loader-filled).
/// Shared by scan and apply.
/// Core of `interposable_gidx` once the global index is known: does a reference
/// to this global bind through the loader — its definition lives in a DSO, or
/// it is a preemptible export of this shared library? Sharing this with the
/// wrapper lets the scan pass resolve `gidx` once per relocation and reuse it.
#[inline]
pub fn is_interposable(resolution: &Resolution, preemptible: &GlobalSet, gidx: GlobalId) -> bool {
    matches!(
        resolution.globals[gidx.index()].def,
        bald_resolve_types::Definition::Dynamic { .. }
    ) || preemptible.contains(&gidx)
}

/// Core of `gotpcrel_relaxable` for a global whose index is already known.
#[inline]
pub fn gotpcrel_relaxable_global(
    resolution: &Resolution,
    preemptible: Option<&GlobalSet>,
    gidx: GlobalId,
) -> bool {
    if preemptible.is_some_and(|p| p.contains(&gidx)) {
        return false;
    }
    matches!(
        resolution.globals[gidx.index()].def,
        Definition::Section(_) | Definition::Common { .. } | Definition::LinkerDefined
    )
}

pub fn gotpcrel_relaxable(
    file_idx: u32,
    obj: &ObjectFile,
    resolution: &Resolution,
    preemptible: Option<&GlobalSet>,
    sym_idx: u32,
) -> bool {
    let i = sym_idx as usize;
    if i >= obj.symbols.len() {
        return false;
    }
    if i >= obj.first_global {
        let gidx = resolution.file_globals[file_idx as usize][i - obj.first_global];
        gotpcrel_relaxable_global(resolution, preemptible, gidx)
    } else {
        !obj.symbols[i].is_undef()
    }
}

/// If the relocation target resolves to a DSO definition, its global index.
pub fn dynamic_gidx(
    file_idx: u32,
    obj: &ObjectFile,
    resolution: &Resolution,
    sym_idx: u32,
) -> Option<GlobalId> {
    let i = sym_idx as usize;
    if i < obj.first_global || i >= obj.symbols.len() {
        return None;
    }
    let gidx = resolution.file_globals[file_idx as usize][i - obj.first_global];
    matches!(
        resolution.globals[gidx.index()].def,
        bald_resolve_types::Definition::Dynamic { .. }
    )
    .then_some(gidx)
}

/// Like `dynamic_gidx`, but also matches preemptible exports: symbols whose
/// references must stay loader-mediated (PLT / GLOB_DAT / symbolic reloc)
/// whether the definition lives in a DSO or in this shared library itself.
pub fn interposable_gidx(
    file_idx: u32,
    obj: &ObjectFile,
    resolution: &Resolution,
    preemptible: &GlobalSet,
    sym_idx: u32,
) -> Option<GlobalId> {
    let i = sym_idx as usize;
    if i < obj.first_global || i >= obj.symbols.len() {
        return None;
    }
    let gidx = resolution.file_globals[file_idx as usize][i - obj.first_global];
    is_interposable(resolution, preemptible, gidx).then_some(gidx)
}

/// Resolve a symbol-table index through a file's already-hoisted global map.
/// The map itself supplies the upper bound, so malformed non-allocated input
/// remains safe without reloading `obj.symbols.len()` on the hot path.
#[inline(always)]
fn mapped_global(
    file_globals: &[GlobalId],
    first_global: usize,
    sym_idx: usize,
) -> Option<GlobalId> {
    if sym_idx < first_global {
        None
    } else {
        file_globals.get(sym_idx - first_global).copied()
    }
}

/// `NOCROSSREFS(.a .b)`: none of these output sections may reference
/// another; `NOCROSSREFS_TO(.to .from...)`: none of the `from` sections may
/// reference `.to`. An overlay is the reason the command exists — only one
/// member is resident, so a call into another lands on whatever is loaded
/// there instead. The check is a walk over the relocations of the sections
/// named, and runs only for a link whose script asked for it.
pub fn check_no_cross_refs<'link, 'names>(
    files: &[FileRef<'link>],
    resolution: &Resolution<'link>,
    placements: &[&'link mut [Placement]],
    outsec_name: &dyn Fn(u32) -> &'names [u8],
    groups: &[(bool, Vec<Vec<u8>>)],
) -> Result<()> {
    for (to_only, sections) in groups {
        // Output section indices in this group, by their position in it.
        let member = |osec: u32| -> Option<usize> {
            let name = outsec_name(osec);
            sections.iter().position(|s| s.as_slice() == name)
        };
        for (fi, obj) in files.iter().enumerate() {
            let file_globals = &resolution.file_globals[fi];
            for (shndx, placement) in placements[fi].iter().enumerate() {
                let Some(from_section) = placement.out_sec.output_section() else {
                    continue;
                };
                let Some(from) = member(from_section.get()) else {
                    continue;
                };
                // Under NOCROSSREFS_TO only the sections after the first may
                // not reference it, and only it.
                if *to_only && from == 0 {
                    continue;
                }
                for rela in obj.relas_for(shndx)? {
                    let si = rela.sym() as usize;
                    // Where the target lives: a global's definition, or the
                    // local symbol's own section.
                    let target = match mapped_global(file_globals, obj.first_global, si) {
                        Some(g) => match resolution.globals[g.index()].def {
                            Definition::Section(r) => files[r.file.index()]
                                .sym_real_shndx(r.sym.index())
                                .and_then(|s| placements[r.file.index()].get(s as usize)),
                            _ => None,
                        },
                        None => obj
                            .sym_real_shndx(si)
                            .and_then(|s| placements[fi].get(s as usize)),
                    };
                    let Some((_target, target_section)) = target.and_then(|target| {
                        target
                            .out_sec
                            .output_section()
                            .map(|section| (target, section))
                    }) else {
                        continue;
                    };
                    let Some(to) = member(target_section.get()) else {
                        continue;
                    };
                    if to == from || (*to_only && to != 0) {
                        continue;
                    }
                    let sym = obj
                        .symbols
                        .get(si)
                        .map(|s| String::from_utf8_lossy(obj.sym_name(s)).into_owned())
                        .unwrap_or_default();
                    bail!(
                        "{}: NOCROSSREFS: `{}` in section {} references `{sym}` in section {}",
                        obj.name,
                        String::from_utf8_lossy(obj.section_name(&obj.sections[shndx])),
                        String::from_utf8_lossy(outsec_name(from_section.get())),
                        String::from_utf8_lossy(outsec_name(target_section.get())),
                    );
                }
            }
        }
    }
    Ok(())
}

pub fn scan_file(
    context: &ScanContext<'_>,
    file_idx: u32,
    obj: &ObjectFile,
    placements: &[Placement],
) -> Result<ScanResult> {
    match context.arch {
        Arch::X86_64 => scan_file_x86_64(context, file_idx, obj, placements),
        Arch::Aarch64 => scan_file_aarch64(context, file_idx, obj, placements),
        Arch::Riscv64 => scan_file_riscv64(context, file_idx, obj, placements),
        Arch::X86 => scan_file_i386(context, file_idx, obj, placements),
    }
}
pub fn got_target(
    file_idx: u32,
    obj: &ObjectFile,
    resolution: &Resolution,
    sym_idx: u32,
) -> Result<GotTarget> {
    let i = sym_idx as usize;
    if i >= obj.symbols.len() {
        bail!("{}: relocation references bad symbol index {i}", obj.name);
    }
    Ok(target_of(
        (i >= obj.first_global)
            .then(|| resolution.file_globals[file_idx as usize][i - obj.first_global]),
        file_idx,
        sym_idx,
    ))
}

/// The exact layout state needed to discover RELR relocation sites.
pub struct RelrLayout<'view, 'link> {
    pub outsecs: &'view [OutputSection],
    pub placements: &'view [&'link mut [Placement]],
    pub got: &'view GotTable,
    pub got_addr: u64,
    pub abs64_sites: &'view [Vec<SectionRelocationId>],
    pub global_flags: &'view [u8],
    pub glob_dat: &'view [GlobalId],
    pub pie: bool,
}

/// The addresses of every R_*_RELATIVE dynamic relocation site, sorted,
/// for RELR packing. THE SINGLE SOURCE for which sites are relative: both
/// `.relr.dyn` sizing (the layout two-pass) and `.relr.dyn` content (the
/// writer) call this, so the two can never disagree — an emit/size mismatch
/// would corrupt the reloc stream. It mirrors the RELATIVE walks in
/// `write_dynamic` exactly, keeping only the site address (the value is
/// already written in place — apply writes S+A for R_*_64 even in PIE, so
/// the loader's in-place bias add produces the final value).
pub fn relr_addresses(
    files: &[FileRef],
    resolution: &Resolution,
    layout: RelrLayout<'_, '_>,
) -> Result<Vec<u64>> {
    let mut addrs: Vec<u64> = Vec::new();
    // Absolute 64-bit data sites that resolve base-relative (PIE only).
    if layout.pie {
        for (fi, obj) in files.iter().enumerate() {
            for &site in &layout.abs64_sites[fi] {
                let shndx = site.section().index();
                let pl = &layout.placements[fi][shndx];
                let osec = &layout.outsecs[pl.out_sec.output_index()];
                let rela = &obj.relas_for(shndx)?[site.relocation().index()];
                if base_relative_target_cached(
                    fi as u32,
                    obj,
                    resolution,
                    layout.global_flags,
                    rela.sym(),
                ) {
                    addrs.push(osec.addr + pl.offset + rela.r_offset);
                }
            }
        }
    }
    // GOT `Addr` slots holding base-relative addresses (any PIC output).
    for &(entry, goff) in &layout.got.entries {
        let GotEntry::Addr(target) = entry else {
            continue;
        };
        let slot_at = layout.got_addr + goff;
        match target {
            GotTarget::Global(gidx) => {
                if !layout.glob_dat.contains(&gidx)
                    && layout.global_flags[gidx.index()] & GF_BASE_REL != 0
                {
                    addrs.push(slot_at);
                }
            }
            GotTarget::Local(f, sidx) => {
                let sym = &files[f.index()].symbols[sidx.index()];
                if !sym.is_abs() && !sym.is_undef() {
                    addrs.push(slot_at);
                }
            }
        }
    }
    addrs.sort_unstable();
    Ok(addrs)
}
