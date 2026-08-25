//! Layout phase 3 and driver: order sections into segments, assign virtual
//! addresses and file offsets, place the TLS template, resolve every symbol
//! value, and assemble the final Layout.

use anyhow::{Context, Result, bail};
use rayon::prelude::*;
use rustc_hash::{FxHashMap, FxHashSet};

use bald_elf::*;
use bald_input::{FileRef, ObjectFile};
use bald_layout_bin::Bin;
use bald_layout_dyn::DynShape;
use bald_resolve::{Definition, Resolution};

pub use bald_layout_types::*;

mod relax;
mod script;
mod veneer;

pub type InputSectionId = (u32, u32);
pub type SectionFold = (InputSectionId, InputSectionId);
type InputSymbolId = (u32, u32);
type NamedSymbol = (Sym, &'static [u8]);
type CachedSymbolOrigin = Option<InputSymbolId>;
type CompactedGlobalRecords = (Vec<NamedSymbol>, Vec<CachedSymbolOrigin>);

/// Final ELF images currently use the direct 16-bit header counts. Relocatable
/// output supports ELF's extended section-index tables, but the executable
/// writer does not; reject those reserved encodings instead of truncating into
/// a different, corrupt count. This runs once, before address assignment.
fn validate_elf_header_counts(
    output_sections: usize,
    program_headers: u64,
    no_section_headers: bool,
) -> Result<()> {
    if program_headers >= u64::from(u16::MAX) {
        bail!(
            "too many program headers ({program_headers}); extended program-header numbering is not supported"
        );
    }
    if !no_section_headers
        && output_sections.saturating_add(4) >= usize::from(SHN_LORESERVE)
    {
        bail!(
            "too many output sections ({}); extended section numbering is not supported for final links",
            output_sections.saturating_add(4)
        );
    }
    Ok(())
}

/// Immutable inputs shared by every pass of one layout computation.
#[derive(Clone, Copy)]
pub struct LayoutInputs<'a> {
    pub files: &'a [FileRef],
    pub dsos: &'a [bald_dynamic::SharedObject],
    pub discarded: &'a [Option<Vec<bool>>],
    pub options: &'a Options<'a>,
    pub merge_roots: Option<&'a [MergeRoot]>,
    pub folds: &'a [SectionFold],
}

/// Ordering rank. Grouped by segment permission (R < RX < RW), NOBITS last.
/// Non-alloc sections (debug info) sort after everything loadable — the
/// segment builder and address assigner rely on their being a strict suffix.
fn section_rank(name: &[u8], flags: u64, sh_type: u32) -> u32 {
    if flags & SHF_ALLOC == 0 {
        return 100;
    }
    let w = flags & SHF_WRITE != 0;
    let x = flags & SHF_EXECINSTR != 0;
    match (w, x) {
        (false, false) => match name {
            // Loader metadata: read early by the dynamic loader, kept in the
            // first R segment alongside the ELF and program headers, before
            // .text (ranks 3–14).
            b".interp" => 3,
            n if n.starts_with(b".note") => 4,
            b".hash" => 5,
            b".gnu.hash" => 5,
            b".dynsym" => 6,
            b".dynstr" => 7,
            n if n.starts_with(b".gnu.version") => 8,
            b".rela.dyn" => 13,
            b".rela.plt" => 13,
            b".relr.dyn" => 13,
            b".got" => 14,
            // Read-only *program* data: placed in its own R segment AFTER
            // .text (ranks 27–29, between .fini=26 and .init_array=30), which
            // is the conventional linker layout. Merging .rodata into the
            // leading metadata run (before .text) is legal but confuses debug
            // tooling — valgrind reports "Can't make sense of .rodata section
            // mapping" because it can't match .rodata to a post-text R segment.
            b".gcc_except_table" => 28,
            b".eh_frame_hdr" => 29,
            b".eh_frame" => 29,
            n if n == b".rodata" || n.starts_with(b".rodata.") => 27,
            n if n.starts_with(b".gcc_except_table") => 28,
            // Any other read-only alloc section is program data, not loader
            // metadata: place it in the post-text R segment too (matching GNU
            // ld's orphan placement) rather than before .text.
            _ => 27,
        },
        (false, true) => match name {
            b".init" => 20,
            b".plt" => 21,
            b".text" => 22,
            b".fini" => 26,
            _ => 24,
        },
        (true, _) => {
            // TLS sections must be contiguous (they form the PT_TLS template
            // image): .tdata directly followed by .tbss.
            if flags & SHF_TLS != 0 {
                if sh_type == SHT_NOBITS { 34 } else { 33 }
            } else if sh_type == SHT_NOBITS {
                40
            } else {
                match name {
                    // The RELRO sections must stay contiguous and lead the
                    // writable segment: the RELRO region spans from the first
                    // to the last of them, so a stray one after .got.plt/.data
                    // (e.g. .preinit_array landing in the default bucket) would
                    // drag .got.plt into RELRO and, under lazy binding, make the
                    // loader's first PLT write fault on a now-read-only page.
                    b".preinit_array" => 29,
                    b".init_array" => 30,
                    b".fini_array" => 31,
                    b".dynamic" => 32,
                    b".data.rel.ro" => 32,
                    b".got" => 32, // writable in dynamic executables
                    b".got.plt" => 33,
                    b".data" => 35,
                    _ => 36,
                }
            }
        }
    }
}

/// Is this output section part of the RELRO region (read-only after the
/// loader applies dynamic relocations)? `.got.plt` joins only under -z now.
fn is_relro(name: &[u8], now: bool) -> bool {
    matches!(
        name,
        b".preinit_array"
            | b".init_array"
            | b".fini_array"
            | b".dynamic"
            | b".got"
            | b".data.rel.ro"
    ) || (now && name == b".got.plt")
}

/// Layout entry. When `-z pack-relative-relocs` is set, relative dynamic
/// relocations pack into `.relr.dyn` — whose encoded size depends on the
/// addresses it encodes, which its own size shifts (it precedes every
/// relative-reloc target in the one RW segment). That circularity resolves
/// by a two-pass: `.relr.dyn` sized 0 for pass 1 gives the correct encoded
/// WORD COUNT (invariant under the uniform shift its real size imposes),
/// then pass 2 sizes it exactly and re-lays-out. The non-RELR path is a
/// single `compute_inner` call, byte-for-byte the same code as before RELR;
/// the size hint rides out-of-band in `opts.relr_hint` so the hot
/// `LayoutInputs` shared across those passes stays immutable.
pub fn compute(
    inputs: LayoutInputs<'_>,
    resolution: &mut Resolution,
    pre: Option<bald_layout_bin::PreLayout>,
) -> Result<Layout> {
    let l0 = compute_inner(&inputs, resolution, pre)?;
    let LayoutInputs {
        files,
        options: opts,
        ..
    } = inputs;
    if !opts.pack_relative_relocs || l0.dynamic.as_ref().and_then(|d| d.relr_dyn_sec).is_none() {
        return Ok(l0);
    }
    let mut addrs = bald_layout_dyn::relr_addresses(files, resolution, &l0)?;
    let relr_bytes = bald_elf::encode_relr(&mut addrs).len() as u64 * 8;
    // Pass 2: size `.relr.dyn` exactly (shift-invariant word count from pass
    // 1) and re-lay-out. `pre` was consumed by pass 1, so rebuild from scratch.
    opts.relr_hint
        .store(relr_bytes, std::sync::atomic::Ordering::Relaxed);
    let l1 = compute_inner(&inputs, resolution, None);
    opts.relr_hint
        .store(0, std::sync::atomic::Ordering::Relaxed);
    l1
}

fn compute_inner(
    inputs: &LayoutInputs<'_>,
    resolution: &mut Resolution,
    pre: Option<bald_layout_bin::PreLayout>,
) -> Result<Layout> {
    let LayoutInputs {
        files,
        options: opts,
        ..
    } = *inputs;
    // Fast path: lay out once, with no relaxation or range-extension thunks.
    // The vast majority of links (and every x86-64 link) end here. Only this
    // first pass may consume precomputed layout work (built concurrently
    // with resolution in main) — relax/thunk re-layouts change its inputs.
    let empty = Deletions::default();
    let layout = build(inputs, resolution, None, &empty, pre)?;
    if opts.arch == Arch::Riscv64 {
        return match opts.relax {
            true => relax_layout(inputs, resolution, layout),
            false => Ok(layout),
        };
    }
    if opts.arch != Arch::Aarch64 {
        return Ok(layout);
    }
    let range = veneer::range_limit();
    if veneer::scan(files, &layout, range)?.is_empty() {
        return Ok(layout);
    }

    // Some CALL26/JUMP26 lands beyond ±128 MB: distribute thunk islands
    // through .text and grow them until the routing stabilizes. Islands only
    // ever gain slots, so this converges; the bound guards against a
    // pathological non-convergence.
    let Some(text) = veneer::text_sec(&layout) else {
        // No .text to host islands — re-run so the scan reports the branch.
        return Ok(layout);
    };
    let positions = veneer::candidates(&layout, text, range);
    let mut counts = vec![0usize; positions.len()];
    // Grow island sizes monotonically (elementwise max) until a build already
    // covers every routed branch. Monotonic growth guarantees convergence in
    // at most one round per branch; the cap is a backstop.
    for _ in 0..64 {
        let islands = veneer::Islands {
            text,
            positions: &positions,
            counts: &counts,
        };
        let mut layout = build(inputs, resolution, Some(&islands), &empty, None)?;
        let r = veneer::route(files, &layout, range, text, &positions, &counts)?;
        if r.counts
            .iter()
            .zip(&counts)
            .all(|(routed, built)| routed <= built)
        {
            veneer::finalize(&mut layout, text, &positions, &counts, &r)?;
            return Ok(layout);
        }
        for (c, routed) in counts.iter_mut().zip(&r.counts) {
            *c = (*c).max(*routed);
        }
    }
    bail!("aarch64 range-extension thunk layout did not converge")
}

/// riscv64: relax the layout by deleting now-unnecessary instruction bytes,
/// re-laying-out until the deletion set stops growing. Monotonic (relaxation
/// only removes bytes, which can only enable more), so it converges quickly;
/// the fast path already produced a correct unrelaxed layout, returned as-is
/// when nothing relaxes.
fn relax_layout(
    inputs: &LayoutInputs<'_>,
    resolution: &mut Resolution,
    unrelaxed: Layout,
) -> Result<Layout> {
    // ICF folding is not supported on RISC-V; keep re-layout passes explicitly
    // fold-free rather than relying on the caller's current architecture gate.
    let inputs = LayoutInputs {
        folds: &[],
        ..*inputs
    };
    let files = inputs.files;
    let mut dels = relax::plan(files, &unrelaxed)?;
    if dels.is_empty() {
        return Ok(unrelaxed);
    }
    let mut prev_total = usize::MAX;
    for _ in 0..16 {
        let layout = build(&inputs, resolution, None, &dels, None)?;
        let next = relax::plan(files, &layout)?;
        let total: usize = next.map.values().map(|v| v.dels.len()).sum();
        if next.map == dels.map {
            return Ok(layout);
        }
        // Guard against a pathological oscillation (should never happen —
        // deletions grow monotonically).
        if total == prev_total && total == dels.map.values().map(|v| v.dels.len()).sum::<usize>() {
            return Ok(layout);
        }
        prev_total = total;
        dels = next;
    }
    // Converged-enough: rebuild once more with the final set.
    build(&inputs, resolution, None, &dels, None)
}

/// One full layout pass. `islands` opens thunk-island gaps in `.text` at the
/// given per-boundary slot counts (present only while resolving out-of-range
/// branches; the fast path passes None and adds nothing).
fn build(
    inputs: &LayoutInputs<'_>,
    resolution: &mut Resolution,
    islands: Option<&veneer::Islands>,
    deletions: &Deletions,
    pre: Option<bald_layout_bin::PreLayout>,
) -> Result<Layout> {
    let LayoutInputs {
        files,
        dsos,
        discarded,
        options: opts,
        merge_roots,
        folds,
    } = *inputs;
    let dbg = std::env::var_os("BALD_LAYOUT_STATS").is_some();
    let mut t0 = std::time::Instant::now();
    let mut mark = |what: &str| {
        if dbg {
            let now = std::time::Instant::now();
            eprintln!("layout.{what}: {:.3} ms", (now - t0).as_secs_f64() * 1e3);
            t0 = now;
        }
    };
    // The relocation scan reads only each placement's `out_sec` and the
    // output sections' flags — binning's serial tail (ctor re-sort, merge
    // dedup, common allocation) mutates offsets/sizes and APPENDS sections,
    // never those fields of existing ones. Snapshot the flags, hand the scan
    // raw views of the placement slices (arena-backed, so the addresses are
    // stable across the move into the other arm), and run both concurrently.
    // Island re-layouts (aarch64 thunk retries) mutate the bin between
    // binning and shape, so they take the sequential path.
    let (mut bin, shape_pre) = if islands.is_none() {
        // Dynamic symbol preparation needs final resolution but no section
        // placement. Run it with bin_core so the later scan arm contains only
        // the live-section relocation walk, shortening the placement-dependent
        // critical path.
        let (core, scan_prepare) = rayon::join(
            || match pre {
                Some(bald_layout_bin::PreLayout::Core(c)) => Ok(c),
                Some(bald_layout_bin::PreLayout::Pre(p, prescan)) => {
                    bald_layout_bin::bin_core(files, discarded, opts, deletions, Some(p), prescan)
                }
                None => bald_layout_bin::bin_core(files, discarded, opts, deletions, None, None),
            },
            || bald_layout_dyn::scan_prepare(files, dsos, resolution, opts),
        );
        let core = core?;
        let scan_prepare = scan_prepare?;
        let flags: Vec<u64> = core.outsecs.iter().map(|s| s.flags).collect();
        let views: Vec<(usize, usize)> = core
            .placements
            .iter()
            .map(|p| (p.as_ptr() as usize, p.len()))
            .collect();
        // Time both arms: one `bin` mark over a join says nothing about which
        // arm is the limiter, and they are very different workloads.
        let (bin_res, scan_res) = rayon::join(
            || {
                let t = std::time::Instant::now();
                let r = bald_layout_bin::bin_finish(
                    files,
                    resolution,
                    opts,
                    deletions,
                    core,
                    merge_roots,
                );
                (r, t.elapsed())
            },
            || {
                let t = std::time::Instant::now();
                let r = bald_layout_dyn::scan_pre(
                    files,
                    dsos,
                    resolution,
                    &views,
                    &flags,
                    opts,
                    Some(scan_prepare),
                );
                (r, t.elapsed())
            },
        );
        let ((bin_res, bt), (scan_res, st)) = (bin_res, scan_res);
        if dbg {
            eprintln!(
                "layout.bin_finish: {:.3} ms  layout.scan_pre: {:.3} ms",
                bt.as_secs_f64() * 1e3,
                st.as_secs_f64() * 1e3
            );
        }
        (bin_res?, Some(scan_res?))
    } else {
        debug_assert!(pre.is_none());
        let bin =
            bald_layout_bin::bin_sections(
                files,
                resolution,
                discarded,
                opts,
                deletions,
                None,
                merge_roots,
            )?;
        (bin, None)
    };
    mark("bin");
    if let Some(isl) = islands {
        isl.apply(&mut bin);
    }
    // Dynamic-shape construction and .eh_frame reconstruction share no
    // mutable state: the former appends output sections, while the latter
    // only reads the already-final placements. They used to run one after
    // the other, leaving the pool under-filled through a serial-heavy shape
    // block. Run them together, then attach the rebuilt unwind sections in
    // the deterministic tail below.
    let has_eh_frame = bin.has_eh_frame;
    let eh_t = std::time::Instant::now();
    let (shape, eh) = rayon::join(
        || {
            bald_layout_dyn::build_dynamic_shape(
                files,
                dsos,
                resolution,
                &mut bin.outsecs,
                &bin.placements,
                opts,
                shape_pre,
            )
        },
        || {
            if has_eh_frame {
                bald_eh_frame::collect(files, resolution, &bin.placements)
            } else {
                Ok(Default::default())
            }
        },
    );
    let mut shape = shape?;
    let eh = eh?;
    if dbg {
        eprintln!(
            "shape.eh_collect(overlapped): {:.3} ms",
            eh_t.elapsed().as_secs_f64() * 1e3
        );
    }
    if !eh.frags.is_empty() {
        let sec = bin.outsecs.get_sec(b".eh_frame", SHF_ALLOC, SHT_PROGBITS);
        let osec = &mut bin.outsecs[sec as usize];
        osec.align = osec.align.max(8);
        osec.size = eh.size;
        shape.eh_sec = Some(sec);
        // --no-eh-frame-hdr drops the search table and the PT_GNU_EH_FRAME
        // segment that points at it, leaving .eh_frame itself in place: an
        // image that supplies its own unwinder does not need the index, and
        // the phdr count below is keyed on the same Option.
        if opts.eh_frame_hdr {
            let hdr = bin
                .outsecs
                .get_sec(b".eh_frame_hdr", SHF_ALLOC, SHT_PROGBITS);
            let osec = &mut bin.outsecs[hdr as usize];
            osec.align = 4;
            // version/enc bytes (4) + eh_frame_ptr (4) + fde_count (4) + table.
            osec.size = 12 + eh.fde_count as u64 * 8;
            shape.eh_hdr_sec = Some(hdr);
        }
    }
    shape.eh = eh;
    mark("shape");
    // --icf: every phase so far treated folded sections as discarded (no
    // copy jobs, no GOT/PLT demands, duplicate FDEs dropped). From here on
    // their symbols must resolve INTO the representative: overwrite each
    // folded placement with its representative's, so address assignment,
    // symbol values, and the symtab writers need no fold awareness at all.
    // Representatives are never themselves folded, so order is free.
    for &((f, s), (rf, rs)) in folds {
        let rep = bin.placements[rf as usize][rs as usize];
        bin.placements[f as usize][s as usize] = rep;
    }
    let r = assign_addresses(files, resolution, bin, shape, opts, deletions, folds);
    mark("assign");
    r
}

fn assign_addresses(
    files: &[FileRef],
    resolution: &mut Resolution,
    bin: Bin,
    shape: DynShape,
    opts: &Options,
    deletions: &Deletions,
    folds: &[SectionFold],
) -> Result<Layout> {
    let Options {
        arch,
        entry,
        pie,
        gnu_unique,
        relro,
        now,
        shared,
        page_size,
        ..
    } = *opts;
    let pic = pie || shared;
    // An explicit -Ttext-segment overrides.
    // Default load address for a fixed-position (non-PIC) image. GNU ld uses
    // a per-target default: riscv64 links non-PIE executables at 0x10000 and
    // i386 at 0x08048000, not the 0x400000 x86-64 and aarch64 use.
    let default_base = match opts.arch {
        Arch::Riscv64 => 0x1_0000,
        Arch::X86 => Arch::X86.default_image_base(),
        _ => BASE_ADDR,
    };
    let base: u64 = if pic {
        0
    } else {
        opts.image_base.unwrap_or(default_base)
    };
    let page = page_size.max(PAGE);
    let Bin {
        outsecs,
        mut placements,
        merge,
        merge_inputs,
        merge_writes,
        many_merge_frags,
        common_offsets,
        common_sec,
        link_order_targets,
        script_plans,
        script_dots,
        mut script_data,
        mut script_fills,
        has_eh_frame: _,
        gnu_properties,
        gnu_property_sec,
        riscv_attributes,
        riscv_attributes_sec,
        build_id_sec,
        package_note_sec,
        memtag_note_sec,
        stack_exec,
    } = bin;
    let OutSecs {
        secs: mut outsecs,
        by_name,
    } = outsecs;
    let DynShape {
        got,
        iplt,
        abs64_sites,
        global_flags,
        mut dyn_info,
        iplt_sec,
        igot_sec,
        rela_iplt_sec,
        eh,
        eh_sec,
        eh_hdr_sec,
        got_sec,
    } = shape;
    // --- `--emit-relocs`: one `.rela.<name>` per output section that had
    // relocated input in it. They are created here, before the ordering, so
    // they take file offsets and section headers like any other non-alloc
    // section; the entries themselves are built once the addresses and the
    // symbol table are final.
    let emit_reloc_secs: Vec<(u32, u32, usize)> = if opts.emit_relocs {
        let mut counts: FxHashMap<u32, usize> = FxHashMap::default();
        for (fi, obj) in files.iter().enumerate() {
            for (shndx, p) in placements[fi].iter().enumerate() {
                // A merged or rebuilt section (SHF_MERGE, .eh_frame) has no
                // linear map from input offset to output offset, so its
                // relocations cannot be rewritten; ld's own output for them
                // is not reproducible here either.
                if p.out_sec >= MERGE_SEC {
                    continue;
                }
                let relas = obj.relas_for(shndx)?;
                // A relocation whose instruction relaxation deleted has
                // nothing left to describe, and is not emitted; the section
                // is sized without it (see the entry loop below).
                let n = match deletions.section(fi as u32, shndx as u32) {
                    None => relas.len(),
                    Some(sd) => relas.iter().filter(|r| !sd.erased(r.r_offset)).count(),
                };
                if n != 0 {
                    *counts.entry(p.out_sec).or_default() += n;
                }
            }
        }
        let mut targets: Vec<(u32, usize)> = counts.into_iter().collect();
        targets.sort_unstable();
        targets
            .into_iter()
            .map(|(target, n)| {
                // i386 emits REL, and the name has to say so: a reader that
                // finds `.rela.text` holding eight-byte entries is being
                // lied to, and `arch/x86/tools/relocs` is exactly such a
                // reader.
                let (prefix, entsize, sh_type) = if arch.is_32bit() {
                    (b".rel".as_slice(), bald_elf::REL32_SIZE, SHT_REL)
                } else {
                    (b".rela".as_slice(), size_of::<Rela>() as u64, SHT_RELA)
                };
                let name: &'static [u8] = Box::leak(
                    [prefix, outsecs[target as usize].name].concat().into_boxed_slice(),
                );
                let idx = outsecs.len() as u32;
                outsecs.push(OutputSection {
                    name,
                    // SHF_INFO_LINK: sh_info names the section these relocate.
                    flags: SHF_INFO_LINK,
                    sh_type,
                    align: arch.word_size(),
                    size: n as u64 * entsize,
                    entsize,
                    addr: 0,
                    lma: 0,
                    offset: 0,
                    rank: 0,
                });
                (idx, target, n)
            })
            .collect()
    } else {
        Vec::new()
    };

    // --- Order sections and group into segments.
    for osec in &mut outsecs {
        osec.rank = section_rank(osec.name, osec.flags, osec.sh_type);
    }
    let mut order: Vec<u32> = (0..outsecs.len() as u32).collect();
    let mut script_anchors: Vec<i64> = Vec::new();
    match opts.script {
        // Script order, with the sections it never named slotted in by their
        // ordinary rank (see `script::order_keys`).
        Some(sc) if sc.insert().is_none() => {
            // --orphan-handling: a section this script never named. Silent by
            // default, as in ld; a build that wants its script to account for
            // the whole image asks to hear about it.
            // Under `discard` there is nothing left to report: the script
            // dropped those sections at binning, before an output section
            // could exist for them.
            if !matches!(
                opts.orphan_handling,
                bald_args::OrphanHandling::Place | bald_args::OrphanHandling::Discard
            ) {
                // Only sections an input section actually landed in: the
                // rest are the linker's own (the `--emit-relocs` tables
                // among them), which no script could have named.
                let mut fed = vec![false; outsecs.len()];
                for file in placements.iter() {
                    for p in file.iter() {
                        if let Some(slot) = fed.get_mut(p.out_sec as usize) {
                            *slot = true;
                        }
                    }
                }
                let orphans = script::orphans(sc, &outsecs, &fed);
                let fatal = opts.orphan_handling == bald_args::OrphanHandling::Error;
                for name in &orphans {
                    let name = String::from_utf8_lossy(name);
                    // Every one of them, then the verdict: a script being
                    // brought up to date wants the whole list, not the first
                    // section that happens to sort early.
                    if fatal {
                        eprintln!("bald: error: orphan section `{name}' is not named by the script");
                    } else {
                        bald_args::warn(format_args!(
                            "orphan section `{name}' is not named by the script"
                        ));
                    }
                }
                if fatal && !orphans.is_empty() {
                    anyhow::bail!(
                        "{} orphan section(s) the script does not name (--orphan-handling=error)",
                        orphans.len()
                    );
                }
            }
            let keys = script::order_keys(sc, &outsecs);
            script_anchors = script::anchors(&keys);
            order.sort_by_key(|&i| keys[i as usize]);
        }
        // An INSERT script only adds sections: rank the image as usual, then
        // move the script's own sections to where its INSERT points.
        script => {
            order.sort_by_key(|&i| {
                let s = &outsecs[i as usize];
                (s.rank, s.name)
            });
            if let Some(sc) = script {
                script::insert_order(sc, &outsecs, &mut order);
            }
        }
    }

    // The TLS template image must start aligned to the whole segment's
    // alignment (e.g. .tbss may be more aligned than .tdata), or TP-relative
    // offsets computed from align_up(vaddr + memsz, align) would be wrong at
    // runtime.
    let tls_align = outsecs
        .iter()
        .filter(|s| s.flags & SHF_TLS != 0)
        .map(|s| s.align)
        .max();
    if let Some(align) = tls_align
        && let Some(&first) = order
            .iter()
            .find(|&&i| outsecs[i as usize].flags & SHF_TLS != 0)
    {
        let osec = &mut outsecs[first as usize];
        osec.align = osec.align.max(align);
    }

    let has_tls = outsecs.iter().any(|s| s.flags & SHF_TLS != 0);
    // RELRO is a page-granular region the linker inserts padding to create.
    // A script's addresses are the author's, not ours to pad, so a script
    // link does not build one.
    let replacing_script = opts.script.filter(|sc| sc.insert().is_none());
    // A script owns the addresses, so the linker cannot pad a RELRO region
    // into existence; `DATA_SEGMENT_RELRO_END` is how a script says where
    // one ends, and without it there is none.
    let relro_enabled =
        relro && dyn_info.is_some() && replacing_script.is_none_or(|sc| sc.marks_relro_end());
    // Program headers that are not LOAD segments: PT_GNU_STACK [+ PT_TLS]
    // [+ PT_GNU_EH_FRAME] [+ PT_NOTE] [+ PT_GNU_PROPERTY] [+ PT_GNU_RELRO],
    // and for a dynamic image PT_PHDR + PT_DYNAMIC [+ PT_INTERP].
    // Allocated notes are only reachable through a PT_NOTE: that is how a
    // crash handler finds `.note.package`, how the loader reads the ABI tag,
    // and how anything reads a note without a section header table.
    let note_groups = note_groups(&outsecs, &order);
    let extra_phdrs = opts.spare_program_headers
        + 1
        + has_tls as u64
        + eh_hdr_sec.is_some() as u64
        + note_groups.len() as u64
        + gnu_property_sec.is_some() as u64
        + relro_enabled as u64
        + match &dyn_info {
            Some(d) => 2 + d.interp_sec.is_some() as u64,
            None => 0,
        };
    // Symbols the script's expressions read that the script does not itself
    // define — `LONG(_start)` in a vector table, `ASSERT(_end < ...)`. They
    // are captured as (output section, offset) so every pass of the walk
    // reads the address that pass assigned, and the values converge with the
    // layout instead of lagging one iteration behind it.
    let script_objsyms: FxHashMap<Vec<u8>, script::ObjSym> = match opts.script {
        None => FxHashMap::default(),
        Some(sc) => sc
            .symbol_refs()
            .into_iter()
            .filter_map(|name| {
                let g = resolution.lookup(name.as_bytes())?;
                let v = match g.def {
                    Definition::Absolute(v) => script::ObjSym::Abs(v),
                    Definition::Section(r) => {
                        let obj = &files[r.file as usize];
                        let sym = obj.symbols.get(r.sym as usize)?;
                        if sym.st_shndx == SHN_ABS {
                            script::ObjSym::Abs(sym.st_value)
                        } else {
                            let p = placements[r.file as usize].get(sym.st_shndx as usize)?;
                            if p.out_sec >= MERGE_SEC {
                                return None;
                            }
                            script::ObjSym::Sec {
                                sec: p.out_sec,
                                off: p.offset + sym.st_value,
                                file: r.file,
                                shndx: sym.st_shndx as u32,
                                val: sym.st_value,
                            }
                        }
                    }
                    _ => return None,
                };
                Some((name.as_bytes().to_vec(), v))
            })
            .collect(),
    };
    // A SECTIONS command owns the allocated image: which sections exist, in
    // what order, at what address, in which segments, and what the symbols
    // it assigns are worth.
    let script_plan = match replacing_script {
        Some(sc) => Some(script::assign(
            script::ScriptLayoutInputs {
                sections: sc,
                order: &order,
                script_dots: &script_dots,
                object_symbols: &script_objsyms,
                provided_symbols: &provided_syms(sc, resolution),
                base,
                page,
            },
            &mut outsecs,
            &script_plans,
            &script_anchors,
            &mut placements,
            extra_phdrs,
            arch,
        )?),
        None => None,
    };

    let mut segments: Vec<Segment> = Vec::new();
    // A replacing script built its own segments from the addresses it chose;
    // otherwise a run of sections sharing one permission set is one segment.
    // -N/-n: one segment carrying everything allocated, with the union of
    // the permissions — which is the whole point of the mode, and why ld
    // warns about the RWX result exactly as bald does.
    let one_segment = opts.magic != bald_args::Magic::Normal;
    if script_plan.is_none() {
        for (pos, &i) in order.iter().enumerate() {
            // Non-alloc sections (a strict suffix, by rank) join no segment.
            if outsecs[i as usize].flags & SHF_ALLOC == 0 {
                continue;
            }
            // --no-rosegment: read-only data joins the executable segment
            // rather than taking a page range of its own, which is what an
            // image counting its segments asks for.
            let perm = match outsecs[i as usize].perm() {
                PF_R if !opts.rosegment => PF_R | PF_X,
                p => p,
            };
            if one_segment {
                match segments.last_mut() {
                    Some(seg) => {
                        seg.last = pos;
                        seg.flags |= perm;
                    }
                    None => segments.push(Segment {
                        flags: perm,
                        first: pos,
                        last: pos,
                        vaddr: 0,
                        paddr: 0,
                        offset: 0,
                        filesz: 0,
                        memsz: 0,
                    }),
                }
                continue;
            }
            // A section placed by hand starts its own LOAD segment even when
            // the permissions would let it share the previous one: that is
            // what keeps the file offset compact while the address jumps,
            // instead of padding the file across the gap.
            let placed = opts
                .section_start
                .iter()
                .any(|(name, _)| name.as_bytes() == outsecs[i as usize].name);
            match segments.last_mut() {
                Some(seg) if seg.flags == perm && !placed => seg.last = pos,
                _ => segments.push(Segment {
                    flags: perm,
                    first: pos,
                    last: pos,
                    vaddr: 0,
                    paddr: 0,
                    offset: 0,
                    filesz: 0,
                    memsz: 0,
                }),
            }
        }
    }

    // --execute-only: code is executable and NOT readable, so an attacker
    // cannot read the instructions it wants to reuse. The first LOAD carries
    // the ELF and program headers, which the loader must be able to read, so
    // it keeps PF_R — and a program whose only allocated content is code
    // (nothing read-only at all) has nowhere to put the headers but there.
    if opts.execute_only {
        let mut demoted = false;
        for (i, seg) in segments.iter_mut().enumerate() {
            if i > 0 && seg.flags == PF_R | PF_X {
                seg.flags = PF_X;
                demoted = true;
            }
        }
        if !demoted {
            bald_args::warn(format_args!(
                "--execute-only: the only executable segment also carries the ELF headers, \
                 which the loader must read; it stays readable"
            ));
        }
    }
    let phnum = match &script_plan {
        Some(p) => p.phnum,
        None => segments.len() as u64 + extra_phdrs,
    };
    validate_elf_header_counts(outsecs.len(), phnum, opts.no_section_headers)?;

    // --- Assign addresses. The ELF and program headers live at the start of
    // the first segment so the kernel maps them along with the first page.
    let headers_size = match &script_plan {
        Some(p) => p.headers_size,
        None => ehdr_size(arch) + phnum * phdr_size(arch),
    };
    let mut vaddr = base + headers_size;
    let mut off = headers_size;

    // RELRO region: the leading run of RELRO sections in the writable segment,
    // ending on a page boundary so the loader can mprotect whole pages.
    let mut relro_start: Option<u64> = None;
    let mut relro_end: u64 = 0;

    // The script path already assigned every allocated address, offset and
    // segment; the built-in path does it here, packing sections into the
    // segments built above.
    let mut script_phdrs = None;
    let mut script_regions: Vec<(String, u64, u64, u64)> = Vec::new();
    let mut script_relro: Option<(u64, u64)> = None;
    let mut common_sec_base: Option<(u32, u64)> = None;
    let script_syms: rustc_hash::FxHashMap<Vec<u8>, u64> = if let Some(p) = script_plan {
        segments = p.segments;
        off = p.file_off;
        vaddr = p.image_end;
        script_phdrs = p.phdrs;
        script_regions = p.regions;
        if let Some((addr, size)) = p.relro {
            script_relro = Some((addr, size));
        }
        // The replay at the final addresses replaces binning's provisional
        // one: same body, real offsets. (Its symbol marks were consumed by
        // the walk that produced them; only the bytes outlive it.)
        script_data = p.replayed.data;
        script_fills = p.replayed.fills;
        if let Some((sec, base)) = p.replayed.commons_base {
            common_sec_base = Some((sec, base));
        }
        p.symbols
    } else {
        for (seg_idx, seg) in segments.iter_mut().enumerate() {
            if seg_idx > 0 {
                vaddr = align_up(vaddr, page);
                off = align_up(off, page);
            }
            // A hand-placed section moves this segment's address without moving
            // its position in the file: the offset only advances to the next page
            // and then to the same page offset the address has, which is the
            // congruence the loader requires. Padding the file across the gap
            // instead would turn -Ttext=0x500000 into a megabyte of zeros.
            let placed_addr = opts.section_start.iter().find_map(|(name, addr)| {
                (name.as_bytes() == outsecs[order[seg.first] as usize].name).then_some(*addr)
            });
            if let Some(addr) = placed_addr {
                if addr < vaddr {
                    bail!(
                        "--section-start: {} at {addr:#x} would overlap the layout \
                         already assigned up to {vaddr:#x}",
                        String::from_utf8_lossy(outsecs[order[seg.first] as usize].name),
                    );
                }
                off = align_up(off, page) + (addr & (page - 1));
                vaddr = addr;
            }
            let (seg_vaddr, seg_off) = if seg_idx == 0 && placed_addr.is_none() {
                (base, 0)
            } else {
                (vaddr, off)
            };
            seg.vaddr = seg_vaddr;
            // Nothing but a script's AT can separate the two.
            seg.paddr = seg_vaddr;
            seg.offset = seg_off;
            let mut prev_relro = false;
            let mut wrote_writable = false;
            for &sec in &order[seg.first..=seg.last] {
                let idx = sec as usize;
                // -n keeps data on a page of its own even inside the single
                // segment; -N is the mode that packs it right behind the
                // text. Address and offset move together, so the file grows
                // by the same padding — which is what ld writes too.
                if opts.magic == bald_args::Magic::NMagic
                    && !wrote_writable
                    && outsecs[idx].flags & SHF_WRITE != 0
                {
                    wrote_writable = true;
                    let aligned = align_up(vaddr, page);
                    off += aligned - vaddr;
                    vaddr = aligned;
                }
                let this_relro = relro_enabled && is_relro(outsecs[idx].name, now);
                // Leaving the RELRO run: pad to a page so the following writable
                // sections (.got.plt under lazy binding, .data, .bss) land on
                // fresh pages the loader leaves writable.
                if prev_relro && !this_relro {
                    let aligned = align_up(vaddr, page);
                    off += aligned - vaddr;
                    vaddr = aligned;
                    relro_end = vaddr;
                }
                prev_relro = this_relro;
                let osec = &mut outsecs[idx];
                // TLS NOBITS (.tbss) occupies no runtime address space: its
                // "addresses" only define offsets within the PT_TLS template
                // image, so neither cursor advances and later sections overlap it.
                if osec.flags & SHF_TLS != 0 && osec.is_nobits() {
                    osec.addr = align_up(vaddr, osec.align);
                    osec.lma = osec.addr;
                    osec.offset = off;
                    continue;
                }
                let pad = align_up(vaddr, osec.align) - vaddr;
                vaddr += pad;
                osec.addr = vaddr;
                osec.lma = vaddr;
                if osec.is_nobits() {
                    osec.offset = off;
                } else {
                    off += pad;
                    osec.offset = off;
                    off += osec.size;
                }
                vaddr += osec.size;
                if this_relro {
                    relro_start.get_or_insert(osec.addr);
                    relro_end = vaddr;
                }
            }
            seg.filesz = off - seg_off;
            seg.memsz = vaddr - seg_vaddr;
        }
        // An INSERT script's sections were laid out by the loop above; its
        // symbols take their values from where they landed.
        match opts.script {
            Some(sc) => script::symbols(
                script::ScriptLayoutInputs {
                    sections: sc,
                    order: &order,
                    script_dots: &script_dots,
                    object_symbols: &script_objsyms,
                    provided_symbols: &provided_syms(sc, resolution),
                    base,
                    page,
                },
                &mut outsecs,
                &mut placements,
                headers_size,
            )?,
            None => Default::default(),
        }
    };
    // The bytes a script contributes itself: its data commands, evaluated
    // now that every address exists, plus the padding its fill pattern
    // covers (whose positions binning already knew).
    if let Some(sc) = opts.script {
        script_fills.extend(script::data_writes(
            sc,
            &outsecs,
            &script_syms,
            &script_objsyms,
            &script_data,
            page,
            headers_size,
        )?);
    }
    let script_writes = script_fills;
    let (relro_addr, relro_size) = match (script_relro, relro_start) {
        (Some(r), _) => r,
        (None, Some(start)) => (start, align_up(relro_end, page) - start),
        (None, None) => (0, 0),
    };
    // The file offset the region starts at. Address minus base only holds
    // when the layout is the linker's own; a script's is not.
    let relro_offset = outsecs
        .iter()
        .find(|o| {
            o.flags & SHF_ALLOC != 0
                && !o.is_nobits()
                && o.addr <= relro_addr
                && relro_addr < o.addr + o.size
        })
        .map(|o| o.offset + (relro_addr - o.addr))
        .unwrap_or(relro_addr.saturating_sub(base));
    // Non-alloc sections (.debug_*, .comment) occupy file space after the
    // loadable image and get no virtual addresses: debuggers and readers
    // find them via section headers, the loader never maps them.
    for &i in &order {
        let osec = &mut outsecs[i as usize];
        if osec.flags & SHF_ALLOC != 0 {
            continue;
        }
        if osec.is_nobits() {
            osec.offset = off;
            continue;
        }
        off = align_up(off, osec.align.max(1));
        osec.offset = off;
        off += osec.size;
    }
    let file_data_end = off;
    // Two allocated sections on the same bytes is a mistake — nearly always
    // a script placing one by hand — and the writer would otherwise catch it
    // as an internal error about overlapping output ranges, which names
    // neither section. GNU ld makes this check by default and so does this;
    // --no-check-sections turns it off.
    if opts.check_sections {
        let mut placed: Vec<u32> = order
            .iter()
            .copied()
            .filter(|&i| {
                let o = &outsecs[i as usize];
                // A TLS NOBITS section is an image of a thread's block, not
                // a range of the address space, so it shares addresses with
                // whatever follows it by design.
                o.flags & SHF_ALLOC != 0
                    && o.size != 0
                    && !(o.flags & SHF_TLS != 0 && o.is_nobits())
            })
            .collect();
        placed.sort_by_key(|&i| outsecs[i as usize].addr);
        // Members of one OVERLAY share an address on purpose: that is what
        // an overlay is.
        let overlay_of = |i: u32| -> Option<u32> {
            opts.script
                .and_then(|sc| sc.output(outsecs[i as usize].name))
                .and_then(|os| os.overlay)
        };
        for w in placed.windows(2) {
            let (a, b) = (&outsecs[w[0] as usize], &outsecs[w[1] as usize]);
            if overlay_of(w[0]).is_some() && overlay_of(w[0]) == overlay_of(w[1]) {
                continue;
            }
            if a.addr + a.size > b.addr {
                bail!(
                    "section {} VMA [{:016x},{:016x}] overlaps section {} VMA [{:016x},{:016x}]",
                    String::from_utf8_lossy(a.name),
                    a.addr,
                    a.addr + a.size - 1,
                    String::from_utf8_lossy(b.name),
                    b.addr,
                    b.addr + b.size - 1,
                );
            }
        }
    }
    let got_addr = got_sec.map(|i| outsecs[i as usize].addr).unwrap_or(0);
    // What `_GLOBAL_OFFSET_TABLE_` names: `.got.plt` on i386 when there is
    // one, `.got` otherwise.
    let got_base = if arch == Arch::X86 {
        dyn_info
            .as_ref()
            .and_then(|d| d.got_plt_sec)
            .map(|i| outsecs[i as usize].addr)
            .unwrap_or(got_addr)
    } else {
        got_addr
    };
    let iplt_addr = iplt_sec.map(|i| outsecs[i as usize].addr).unwrap_or(0);
    let igot_addr = igot_sec.map(|i| outsecs[i as usize].addr).unwrap_or(0);
    let rela_iplt_bounds = rela_iplt_sec
        .map(|i| {
            let s = &outsecs[i as usize];
            (s.addr, s.addr + s.size)
        })
        .unwrap_or((0, 0));

    // --- PT_TLS template image bounds and the thread pointer.
    let tls = if has_tls {
        let mut t = TlsInfo {
            vaddr: u64::MAX,
            offset: 0,
            filesz: 0,
            memsz: 0,
            align: 1,
        };
        let mut filesz_end = 0u64;
        let mut memsz_end = 0u64;
        for osec in outsecs.iter().filter(|s| s.flags & SHF_TLS != 0) {
            if osec.addr < t.vaddr {
                t.vaddr = osec.addr;
                t.offset = osec.offset;
            }
            t.align = t.align.max(osec.align);
            memsz_end = memsz_end.max(osec.addr + osec.size);
            if !osec.is_nobits() {
                filesz_end = filesz_end.max(osec.addr + osec.size);
            }
        }
        t.filesz = filesz_end.saturating_sub(t.vaddr);
        t.memsz = memsz_end - t.vaddr;
        Some(t)
    } else {
        None
    };
    // Thread-pointer placement differs by ABI variant. x86-64 (variant 2)
    // puts TP at the end of the TLS block, so variables sit below it at
    // negative offsets: TP = align_up(block_end, align). aarch64 (variant 1)
    // puts TP before the block with a fixed two-word (16-byte) TCB reserved
    // in between: TP = block_start - align_up(16, align). riscv64 points TP
    // directly at the start of the TLS block (its TCB sits at negative
    // offsets): TP = block_start. Either way TPREL(x) = x - tp_addr.
    let tp_addr = tls
        .map(|t| match arch {
            Arch::Aarch64 => t.vaddr - align_up(TCB_SIZE_AARCH64, t.align),
            // i386 is variant 2 as well: TP at the end of the block.
            Arch::X86_64 | Arch::X86 => align_up(t.vaddr + t.memsz, t.align),
            Arch::Riscv64 => t.vaddr,
        })
        .unwrap_or(0);

    // --- Compute values for globals.
    let image_end = vaddr;
    let file_backed_end = outsecs
        .iter()
        .filter(|s| !s.is_nobits() && s.flags & SHF_ALLOC != 0)
        .map(|s| s.addr + s.size)
        .max()
        .unwrap_or(base);
    let bss_start = by_name
        .get(b".bss".as_slice())
        .map(|&i| outsecs[i as usize].addr)
        .unwrap_or(file_backed_end);
    // End of the executable region, for the traditional etext/_etext/__etext.
    let exec_end = outsecs
        .iter()
        .filter(|s| s.flags & SHF_EXECINSTR != 0)
        .map(|s| s.addr + s.size)
        .max()
        .unwrap_or(base);
    // riscv64's GP anchor, shared by the two places that need it: the value
    // of `__global_pointer$` itself, and the relaxation pass, which may only
    // turn an absolute access into a gp-relative one when the link really
    // does define the register's contents.
    let gp_anchor = || {
        by_name
            .get(b".sdata".as_slice())
            .or_else(|| by_name.get(b".data".as_slice()))
            .map(|&i| outsecs[i as usize].addr)
            .unwrap_or(bss_start)
            .wrapping_add(0x800)
    };
    // Only when something referenced the name, because that reference is
    // what puts the value in `gp` at runtime: the startup code's
    // `la gp, __global_pointer$`. Nothing referencing it means nothing sets
    // it, and a gp-relative instruction would read from a garbage register.
    // Not in a shared library: `gp` is loaded once by the executable's
    // startup code and points at *its* small-data window, so an access
    // inside a library that named gp would read the wrong module's data.
    // (A PIE is fine — its own startup sets gp, and the library's data and
    // gp move together.)
    let gp_addr = (arch == Arch::Riscv64
        && opts.relax_gp
        && !opts.shared
        && resolution
            .lookup(b"__global_pointer$")
            .is_some_and(|g| matches!(g.def, Definition::LinkerDefined)))
    .then(gp_anchor);
    let array_bounds = |name: &[u8]| -> (u64, u64) {
        by_name
            .get(name)
            .map(|&i| {
                let s = &outsecs[i as usize];
                (s.addr, s.addr + s.size)
            })
            .unwrap_or((0, 0))
    };

    // Convert COPY offsets to absolute .bss addresses.
    if let Some(d) = &mut dyn_info
        && !d.copies.is_empty()
    {
        let bss_addr = outsecs[*by_name.get(b".bss".as_slice()).unwrap() as usize].addr;
        for (_, off) in &mut d.copies {
            *off += bss_addr;
        }
    }

    // Commons live in .bss, or wherever a script's `*(COMMON)` put them.
    // Under a replacing script the block's offset inside that section comes
    // from the replay at the final address, not from binning's provisional
    // pass, so the offsets recorded there are rebased onto it.
    if let Some(csec) = common_sec {
        let base_addr = outsecs[csec as usize].addr;
        let shift = match common_sec_base {
            Some((sec, base)) if sec == csec => base,
            _ => 0,
        };
        for (gidx, offset) in &common_offsets {
            resolution.globals[*gidx as usize].value = base_addr + shift + offset;
        }
    }
    // Output section index (in the section header table) per outsec. Static
    // symbol records are emitted below while the value-assignment passes
    // already have each symbol and placement hot; the writer no longer needs
    // to rescan both tables before it can size the output mapping.
    let emit_symtab = !opts.strip_all;
    // The per-local input indices: the incremental patcher needs them to
    // repair a symbol in place, and --emit-relocs needs them to rewrite a
    // relocation against the output's symbol table.
    let record_origins =
        emit_symtab && (bald_input::cache::incremental_recording() || opts.emit_relocs);
    let mut sec_shndx = Vec::new();
    if emit_symtab {
        sec_shndx.resize(outsecs.len(), 0u16);
        for (pos, &i) in order.iter().enumerate() {
            sec_shndx[i as usize] = (pos + 1) as u16;
        }
    }
    let bss_shndx = if emit_symtab {
        outsecs
            .iter()
            .position(|s| s.name == b".bss")
            .map(|i| sec_shndx[i])
            .unwrap_or(SHN_ABS)
    } else {
        SHN_ABS
    };
    let tls_vaddr = tls.map(|t| t.vaddr).unwrap_or(0);

    // Each global's value depends only on read-only shared state (placements,
    // outsecs, merge, iplt, dyn_info) and writes only its own slot, so this
    // scatters across cores. On large links (100k+ globals) it is a serial
    // hotspot otherwise. The optional output record is a by-product of the
    // same pass, replacing collect_symtab's second walk.
    type GlobalOut = (Sym, &'static [u8], Option<(u32, u32)>);
    type FastGlobalOut = (Sym, &'static [u8]);
    enum GlobalRecords {
        General(Vec<Option<GlobalOut>>),
        Fast(Vec<Option<FastGlobalOut>>),
    }
    // Generated export surfaces can carry hundreds of thousands of ordinary
    // section-defined globals. Keep the general resolver unchanged below,
    // but let that qualitatively different shape bypass its XINDEX, merge,
    // relaxation and IFUNC machinery when the already-inspected record proves
    // none applies. The high gate keeps ordinary links on their established
    // instruction path.
    let fast_regular_globals = emit_symtab
        && !record_origins
        && resolution.globals.len() >= 262_144
        && deletions.is_empty();
    // Which output section an address falls in, as a section-header index:
    // the allocated section with the largest address not above it, provided
    // the address is inside (its end counts — `_end` is the byte after
    // `.bss` and ld still calls it a `.bss` symbol). TLS sections are out:
    // their addresses are offsets into the thread image, not places.
    // Only when there is a symbol table to put them in: `sec_shndx` is
    // empty under `-s`.
    let mut by_addr: Vec<(u64, u64, u16)> = order
        .iter()
        .map(|&i| &outsecs[i as usize])
        .zip(order.iter())
        .filter(|(o, _)| o.flags & SHF_ALLOC != 0 && o.flags & SHF_TLS == 0)
        .filter(|_| !sec_shndx.is_empty())
        .map(|(o, &i)| (o.addr, o.addr + o.size, sec_shndx[i as usize]))
        .collect();
    by_addr.sort_unstable();
    let section_of_value = |v: u64| -> Option<u16> {
        let at = by_addr.partition_point(|&(addr, _, _)| addr <= v);
        let below = &by_addr[..at];
        // Inside one, first. Then the one that ENDS here — `_end` is the
        // byte after `.bss` and ld still calls it a `.bss` symbol, even when
        // another (empty) section starts at that address. Only then the one
        // that starts here.
        below
            .iter()
            .rev()
            .find(|&&(addr, end, _)| addr <= v && v < end)
            .or_else(|| {
                below
                    .iter()
                    .rev()
                    .find(|&&(addr, end, _)| end == v && addr < end)
            })
            .or_else(|| below.iter().rev().find(|&&(addr, _, _)| addr == v))
            .map(|&(_, _, shndx)| shndx)
    };
    // Names the script marked ABSOLUTE: those stay absolute wherever they
    // land.
    let absolute_syms: FxHashSet<&[u8]> = opts
        .script
        .map(|sc| {
            sc.absolute_symbols()
                .into_iter()
                .map(|n| n.as_bytes())
                .collect()
        })
        .unwrap_or_default();

    let resolve_global = |gidx: usize, g: &mut bald_resolve::Global| -> Result<Option<GlobalOut>> {
        let emitted = match g.def {
            Definition::Section(r) => {
                let obj = &files[r.file as usize];
                let sym = &obj.symbols[r.sym as usize];
                let placed = obj
                    .sym_real_shndx(r.sym as usize)
                    .and_then(|x| placements[r.file as usize].get(x as usize).map(|p| (x, p)));
                // Globals whose defining section was garbage-collected are
                // unreferenced by construction; give them address 0.
                if placed.is_some_and(|(_, p)| p.out_sec == DROPPED) {
                    g.value = 0;
                    return Ok(None);
                }
                g.value = section_sym_value(
                    obj,
                    r.file,
                    r.sym as usize,
                    placed,
                    &outsecs,
                    &merge,
                    deletions,
                )
                .with_context(|| {
                    format!(
                        "resolving symbol {} in {}",
                        String::from_utf8_lossy(g.name),
                        obj.name
                    )
                })?;
                // Referenced IFUNCs get a canonical .iplt stub address; the
                // raw resolver address feeds the IRELATIVE record instead.
                if sym.sym_type() == STT_GNU_IFUNC
                    && let Some(&slot) = iplt.slots.get(&GotTarget::Global(gidx as u32))
                {
                    g.value = iplt_addr + slot as u64 * IPLT_ENTRY_SIZE;
                }
                if !emit_symtab {
                    None
                } else {
                    let shndx = if sym.is_abs() {
                        SHN_ABS
                    } else {
                        let (_, p) = placed.expect("resolved section definition has a section");
                        if p.out_sec == DROPPED || p.out_sec == EH_FRAME_SEC {
                            return Ok(None);
                        }
                        if p.out_sec == MERGE_SEC {
                            let fm = &merge[p.offset as usize];
                            sec_shndx[fm.outsec as usize]
                        } else {
                            sec_shndx[p.out_sec as usize]
                        }
                    };
                    Some((
                        Sym {
                            st_name: 0,
                            st_info: plain_binding(sym.st_info, gnu_unique),
                            st_other: g.visibility(),
                            st_shndx: shndx,
                            st_value: if sym.sym_type() == STT_TLS {
                                g.value - tls_vaddr
                            } else {
                                g.value
                            },
                            st_size: sym.st_size,
                        },
                        g.name,
                        Some((r.file, r.sym)),
                    ))
                }
            }
            Definition::Common { size, .. } => emit_symtab.then_some({
                (
                    Sym {
                        st_name: 0,
                        st_info: (STB_GLOBAL << 4) | STT_OBJECT,
                        st_other: g.visibility(),
                        st_shndx: bss_shndx,
                        st_value: g.value,
                        st_size: size,
                    },
                    g.name,
                    None,
                )
            }),
            Definition::Absolute(v) => {
                g.value = v;
                emit_symtab.then_some({
                    (
                        Sym {
                            st_name: 0,
                            st_info: (STB_GLOBAL << 4) | STT_NOTYPE,
                            st_other: g.visibility(),
                            st_shndx: SHN_ABS,
                            st_value: v,
                            st_size: 0,
                        },
                        g.name,
                        None,
                    )
                })
            }
            Definition::WeakUndef => {
                g.value = 0;
                // As above: a kept relocation against it needs a name.
                (emit_symtab && opts.emit_relocs).then_some({
                    (
                        Sym {
                            st_name: 0,
                            st_info: (STB_WEAK << 4) | STT_NOTYPE,
                            st_other: 0,
                            st_shndx: SHN_UNDEF,
                            st_value: 0,
                            st_size: 0,
                        },
                        g.name,
                        None,
                    )
                })
            }
            Definition::DeferredUndef => {
                g.value = DEFERRED_VALUE;
                None
            }
            Definition::Dynamic { sym_type, weak, .. } => {
                // Canonical PLT entry for functions, .bss copy for data with
                // direct references, 0 (GLOB_DAT slot) otherwise.
                g.value = 0;
                if let Some(d) = &dyn_info {
                    if d.plt_map.contains_key(&(gidx as u32)) {
                        g.value = d.plt_addr(&outsecs, gidx as u32);
                    } else if let Some(&(_, addr)) =
                        d.copies.iter().find(|(gi, _)| *gi == gidx as u32)
                    {
                        g.value = addr;
                    }
                }
                // An import is not in the static symbol table of an ordinary
                // link — it is in .dynsym, where the loader looks. Under
                // --emit-relocs it has to be: a relocation the link keeps has
                // to name the symbol it was against, and ld emits the same
                // UND entry for exactly that reason.
                (emit_symtab && opts.emit_relocs)
                    .then_some({
                        (
                            Sym {
                                st_name: 0,
                                st_info: (if weak { STB_WEAK } else { STB_GLOBAL } << 4) | sym_type,
                                st_other: 0,
                                st_shndx: SHN_UNDEF,
                                st_value: 0,
                                st_size: 0,
                            },
                            g.name,
                            None,
                        )
                    })
                    .or(None)
            }
            Definition::LinkerDefined => {
                // A script assignment outranks the built-in meaning of a
                // name: a script that says `_end = 0x8000;` means it.
                g.value = if let Some(&v) = script_syms.get(g.name) {
                    v
                } else {
                    match g.name {
                        b"__ehdr_start" | b"__executable_start" => base,
                        b"_edata" | b"edata" => file_backed_end,
                        b"etext" | b"_etext" | b"__etext" => exec_end,
                        b"__bss_start" => bss_start,
                        b"_end" | b"end" => image_end,
                        b"_GLOBAL_OFFSET_TABLE_" => got_base,
                        // Offset 0 of this module's TLS block, so a local-dynamic
                        // sequence's DTPOFF addends land on the right variable.
                        b"_TLS_MODULE_BASE_" => tls_vaddr,
                        // riscv64 GP anchor. GNU ld sets __global_pointer$ to
                        // __SDATA_BEGIN__ + 0x800 so gp+/-2KiB covers it.
                        b"__global_pointer$" => gp_anchor(),
                        b"_DYNAMIC" => array_bounds(b".dynamic").0,
                        b"__init_array_start" => array_bounds(b".init_array").0,
                        b"__init_array_end" => array_bounds(b".init_array").1,
                        b"__fini_array_start" => array_bounds(b".fini_array").0,
                        b"__fini_array_end" => array_bounds(b".fini_array").1,
                        b"__preinit_array_start" | b"__preinit_array_end" => 0,
                        b"__rela_iplt_start" | b"__rel_iplt_start" => rela_iplt_bounds.0,
                        b"__rela_iplt_end" | b"__rel_iplt_end" => rela_iplt_bounds.1,
                        n if n.starts_with(b"__start_") => array_bounds(&n[b"__start_".len()..]).0,
                        n if n.starts_with(b"__stop_") => array_bounds(&n[b"__stop_".len()..]).1,
                        _ => unreachable!(),
                    }
                };
                emit_symtab.then(|| {
                    (
                        Sym {
                            st_name: 0,
                            st_info: (STB_GLOBAL << 4) | STT_NOTYPE,
                            st_other: g.visibility(),
                            // A linker-defined symbol belongs to the section
                            // its value falls in, as ld's does: `_text` is a
                            // `T`, `__bss_stop` a `B`. Absolute only when
                            // nothing contains it — or when the script said
                            // ABSOLUTE, which is what that function is for.
                            // The kernel's kallsyms rejects an image where a
                            // symbol inside `.text` claims to be absolute.
                            st_shndx: if absolute_syms.contains(g.name) {
                                SHN_ABS
                            } else {
                                section_of_value(g.value).unwrap_or(SHN_ABS)
                            },
                            st_value: g.value,
                            st_size: 0,
                        },
                        g.name,
                        None,
                    )
                })
            }
        };
        Ok(emitted)
    };
    let resolve_fast_global =
        |gidx: usize, g: &mut bald_resolve::Global| -> Result<Option<FastGlobalOut>> {
            if let Definition::Section(r) = g.def {
                let obj = &files[r.file as usize];
                let sym = &obj.symbols[r.sym as usize];
                let shndx = sym.st_shndx;
                if shndx != SHN_UNDEF
                    && shndx < SHN_LORESERVE
                    && sym.sym_type() != STT_GNU_IFUNC
                    && let Some(p) = placements[r.file as usize].get(shndx as usize)
                    && p.out_sec < MERGE_SEC
                {
                    g.value = outsecs[p.out_sec as usize].addr + p.offset + sym.st_value;
                    return Ok(Some((
                        Sym {
                            st_name: 0,
                            st_info: plain_binding(sym.st_info, gnu_unique),
                            st_other: g.visibility(),
                            st_shndx: sec_shndx[p.out_sec as usize],
                            st_value: if sym.sym_type() == STT_TLS {
                                g.value - tls_vaddr
                            } else {
                                g.value
                            },
                            st_size: sym.st_size,
                        },
                        g.name,
                    )));
                }
            }
            resolve_global(gidx, g).map(|out| out.map(|(sym, name, _)| (sym, name)))
        };

    // --retain-symbols-file: the file lists the only names `.symtab` keeps.
    // A link that asks for it is trimming a symbol table it will ship, so the
    // set is built once and consulted from the per-file walks below.
    let retain_set: Option<FxHashSet<&[u8]>> = opts
        .retain_symbols
        .as_ref()
        .map(|names| names.iter().map(|n| n.as_slice()).collect());

    let mut global_records = if emit_symtab {
        if fast_regular_globals {
            GlobalRecords::Fast(collect_global_records(
                &mut resolution.globals,
                resolve_fast_global,
            )?)
        } else {
            GlobalRecords::General(collect_global_records(
                &mut resolution.globals,
                resolve_global,
            )?)
        }
    } else {
        // The only failure is malformed input. Keep Result off Rayon's
        // per-item plumbing and publish the rare error through one slot.
        let val_err = std::sync::Mutex::new(None);
        resolution
            .globals
            .par_iter_mut()
            .enumerate()
            .for_each(|(gidx, g)| {
                if let Err(e) = resolve_global(gidx, g) {
                    *val_err
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(e);
                }
            });
        if let Some(e) = val_err.into_inner().unwrap() {
            return Err(e);
        }
        GlobalRecords::General(Vec::new())
    };

    if let Some(retain) = &retain_set {
        // A global that a kept relocation names stays whichever way the file
        // votes: the record has to point at a symbol, and ld keeps the ones
        // relocations need for the same reason. Locals need no rescue — a
        // dropped local's relocation is described by its section and an
        // offset within it, exactly as a compiler temporary's already is.
        let needed = if opts.emit_relocs {
            relocation_globals(files, &placements, resolution)?
        } else {
            Vec::new()
        };
        let keep = |gidx: usize, sym: &Sym, name: &[u8]| {
            // An undefined symbol names something this link did not define;
            // dropping it would leave the reference unattributable, and ld
            // keeps those too.
            sym.is_undef() || retain.contains(name) || needed.get(gidx).copied().unwrap_or(false)
        };
        match &mut global_records {
            GlobalRecords::General(records) => {
                for (gidx, record) in records.iter_mut().enumerate() {
                    if record.as_ref().is_some_and(|(s, n, _)| !keep(gidx, s, n)) {
                        *record = None;
                    }
                }
            }
            GlobalRecords::Fast(records) => {
                for (gidx, record) in records.iter_mut().enumerate() {
                    if record.as_ref().is_some_and(|(s, n)| !keep(gidx, s, n)) {
                        *record = None;
                    }
                }
            }
        }
    }
    let global_records = global_records;

    // --- Precompute every symbol's value per file (parallel). The relocation
    // loop then never touches a hash map: locals are computed from placements,
    // globals are a single indexed load.
    // Alongside each value, precompute whether the symbol is a section symbol
    // pointing into a SHF_MERGE output section. The apply pass tests this for
    // every relocation (section-relative relocations dominate), and the direct
    // form is three loads including a nested `placements` index; a per-symbol
    // flag collapses it to one. The addend still selects the fragment at apply
    // time, so only the *predicate* is precomputed here, not the value.
    // Compact globals concurrently with the per-file value/local-symbol
    // pass. Both are stable indexed scatters, preserving the established
    // file-then-resolution output order byte for byte.
    let ((global_syms, global_origins), per_file) = rayon::join(
        || {
            if !emit_symtab {
                return (Vec::new(), Vec::new());
            }
            match &global_records {
                GlobalRecords::General(records) => {
                    compact_global_records(records, record_origins, |(sym, name, origin)| {
                        ((sym, name), origin)
                    })
                }
                GlobalRecords::Fast(records) => {
                    compact_global_records(records, false, |record| (record, None))
                }
            }
        },
        || {
            files
                .par_iter()
                .enumerate()
                .map(|(file_idx, obj)| {
                    // Arena-backed: these tables live for the rest of the link, so a
                    // malloc/free pair per file is pure overhead.
                    let vals = bald_input::arena_slice_zeroed::<u64>(obj.symbols.len());
                    let mflags = bald_input::arena_slice_uninit::<bool>(obj.symbols.len());
                    let local_cap = obj.first_global.min(obj.symbols.len());
                    let local_out = if emit_symtab {
                        bald_input::arena_slice_uninit::<(Sym, &'static [u8])>(local_cap)
                    } else {
                        &mut []
                    };
                    let idxs = if record_origins {
                        bald_input::arena_slice_zeroed::<u32>(local_cap)
                    } else {
                        &mut []
                    };
                    let mut nlocal = 0usize;
                    // The ELF symbol table is already partitioned at
                    // first_global. Keep locals and globals in separate hot
                    // loops so neither pays repeated boundary tests or carries
                    // the other class's value/symtab branches.
                    for (i, sym) in obj.symbols[..local_cap].iter().enumerate() {
                        let ty = sym.sym_type();
                        let undef = sym.is_undef();
                        let placed = obj
                            .sym_real_shndx(i)
                            .and_then(|x| placements[file_idx].get(x as usize).map(|p| (x, p)));
                        mflags[i].write(
                            ty == STT_SECTION
                                && placed.is_some_and(|(_, p)| p.out_sec == MERGE_SEC),
                        );
                        // Locals in dropped or eh-frame sections keep value 0;
                        // relocations against them only occur from sections we also
                        // dropped. The same predicate excludes them from .symtab,
                        // so compute it once before either consumer.
                        let dropped = placed.is_some_and(|(_, p)| {
                            p.out_sec == DROPPED || p.out_sec == EH_FRAME_SEC
                        });
                        if !undef && !dropped {
                            vals[i] = section_sym_value(
                                obj,
                                file_idx as u32,
                                i,
                                placed,
                                &outsecs,
                                &merge,
                                deletions,
                            )
                            .unwrap_or(0);
                            if ty == STT_GNU_IFUNC
                                && let Some(&slot) =
                                    iplt.slots.get(&GotTarget::Local(file_idx as u32, i as u32))
                            {
                                vals[i] = iplt_addr + slot as u64 * IPLT_ENTRY_SIZE;
                            }
                        }
                        if !emit_symtab || ty == STT_SECTION || undef || dropped {
                            continue;
                        }
                        let name_tail = obj.sym_name_tail(sym);
                        if name_tail.first().copied().unwrap_or(0) == 0
                            || name_tail.starts_with(b".L")
                        {
                            continue;
                        }
                        if retain_set
                            .as_ref()
                            .is_some_and(|retain| !retain.contains(name_tail))
                        {
                            continue;
                        }
                        let shndx = if sym.is_abs() {
                            SHN_ABS
                        } else {
                            let Some((_, p)) = placed else {
                                continue;
                            };
                            if p.out_sec == MERGE_SEC {
                                let fm = &merge[p.offset as usize];
                                sec_shndx[fm.outsec as usize]
                            } else {
                                sec_shndx[p.out_sec as usize]
                            }
                        };
                        local_out[nlocal].write((
                            Sym {
                                st_name: 0,
                                st_info: plain_binding(sym.st_info, gnu_unique),
                                st_other: 0,
                                st_shndx: shndx,
                                st_value: if ty == STT_TLS {
                                    vals[i] - tls_vaddr
                                } else {
                                    vals[i]
                                },
                                st_size: sym.st_size,
                            },
                            obj.sym_name(sym),
                        ));
                        if record_origins {
                            idxs[nlocal] = i as u32;
                        }
                        nlocal += 1;
                    }
                    for (gi, sym) in obj.symbols[local_cap..].iter().enumerate() {
                        let i = local_cap + gi;
                        let ty = sym.sym_type();
                        // Ordinary globals only copy their resolved value.
                        // STT_SECTION globals additionally need the merge flag
                        // consumed by the relocation applier.
                        let placed = if ty == STT_SECTION {
                            obj.sym_real_shndx(i)
                                .and_then(|x| placements[file_idx].get(x as usize).map(|p| (x, p)))
                        } else {
                            None
                        };
                        mflags[i].write(
                            ty == STT_SECTION
                                && placed.is_some_and(|(_, p)| p.out_sec == MERGE_SEC),
                        );
                        let gidx = resolution.file_globals[file_idx][gi];
                        vals[i] = resolution.globals[gidx as usize].value;
                    }
                    // SAFETY: each slot below nlocal was initialized exactly
                    // once; the MaybeUninit suffix is never exposed.
                    let local_out = unsafe {
                        std::slice::from_raw_parts(
                            local_out.as_ptr().cast::<(Sym, &'static [u8])>(),
                            nlocal,
                        )
                    };
                    // SAFETY: the symbol loop initializes every flag slot
                    // exactly once before any per-file table is exposed.
                    let mflags = unsafe {
                        std::slice::from_raw_parts(mflags.as_ptr().cast::<bool>(), mflags.len())
                    };
                    (
                        &*vals,
                        mflags,
                        local_out,
                        if record_origins { &idxs[..nlocal] } else { &[] },
                    )
                })
                .collect::<Vec<_>>()
        },
    );
    let mut values = Vec::with_capacity(per_file.len());
    let mut merge_sym = Vec::with_capacity(per_file.len());
    let mut local_chunks: Vec<&'static [(Sym, &'static [u8])]> =
        Vec::with_capacity(if emit_symtab { per_file.len() } else { 0 });
    let mut local_idxs = Vec::with_capacity(if emit_symtab { per_file.len() } else { 0 });
    for (vals, mflags, locals, idxs) in per_file {
        values.push(vals);
        merge_sym.push(mflags);
        if emit_symtab {
            local_chunks.push(locals);
            local_idxs.push(idxs);
        }
    }
    // --- `--emit-relocs`: the entries themselves.
    //
    // Every relocation the link consumed is written out again, against the
    // output's sections and symbols: r_offset becomes the address of the
    // site, the symbol index points into the output symbol table, and a
    // relocation against a section symbol carries the input section's
    // position inside its output section in the addend. Section symbols do
    // not otherwise exist in an executable's symbol table, so the ones these
    // need are appended to the locals here, exactly as ld adds them.
    let mut emit_relocs: Vec<(u32, u32, Vec<Rela>)> = Vec::new();
    if !emit_reloc_secs.is_empty() && emit_symtab {
        let n_file_locals: usize = local_chunks.iter().map(|c| c.len()).sum();
        // One STT_SECTION local per output section, in section-header order —
        // minus the relocation sections this flag is creating, which ld does
        // not name either and no record points at.
        let named_sec = |i: u32| {
            let osec = &outsecs[i as usize];
            osec.sh_type != SHT_RELA || osec.flags & SHF_ALLOC != 0
        };
        let section_syms: Vec<(Sym, &'static [u8])> = order
            .iter()
            .filter(|&&i| named_sec(i))
            .map(|&i| {
                (
                    Sym {
                        st_name: 0,
                        st_info: (STB_LOCAL << 4) | STT_SECTION,
                        st_other: 0,
                        st_shndx: sec_shndx[i as usize],
                        st_value: outsecs[i as usize].addr,
                        st_size: 0,
                    },
                    // Named, as ld names them: a reader showing a relocation
                    // against a section should print the section.
                    outsecs[i as usize].name,
                )
            })
            .collect();
        // outsec index -> its section symbol's index in the output table.
        let mut section_sym: Vec<u32> = vec![0; outsecs.len()];
        for (k, &i) in order.iter().filter(|&&i| named_sec(i)).enumerate() {
            section_sym[i as usize] = (1 + n_file_locals + k) as u32;
        }
        // gidx -> its slot among the globals, which follow every local.
        let first_global_out = (1 + n_file_locals + section_syms.len()) as u32;
        let mut global_sym: Vec<u32> = vec![0; resolution.globals.len()];
        {
            let mut slot = 0u32;
            let mut assign = |gidx: usize, present: bool| {
                if present {
                    global_sym[gidx] = first_global_out + slot;
                    slot += 1;
                }
            };
            match &global_records {
                GlobalRecords::General(records) => {
                    for (gidx, r) in records.iter().enumerate() {
                        assign(gidx, r.is_some());
                    }
                }
                GlobalRecords::Fast(records) => {
                    for (gidx, r) in records.iter().enumerate() {
                        assign(gidx, r.is_some());
                    }
                }
            }
        }
        // file -> the base of its locals, for the binary search below.
        let mut local_base = Vec::with_capacity(local_chunks.len());
        {
            let mut at = 1u32;
            for c in &local_chunks {
                local_base.push(at);
                at += c.len() as u32;
            }
        }
        // One pass over the placements, in parallel per file, into a bucket
        // per relocation section — rather than a scan of every section in the
        // link once per output section, which is quadratic in a link with a
        // hundred of them.
        let slot_of: FxHashMap<u32, usize> = emit_reloc_secs
            .iter()
            .enumerate()
            .map(|(k, &(_, target, _))| (target, k))
            .collect();
        let per_file: Vec<Vec<Vec<Rela>>> = bald_input::par_collect_ok(
            files.par_iter().enumerate().map(|(fi, obj)| -> Result<_> {
                let mut buckets: Vec<Vec<Rela>> = vec![Vec::new(); emit_reloc_secs.len()];
                for (shndx, p) in placements[fi].iter().enumerate() {
                    let Some(&slot) = slot_of.get(&p.out_sec) else {
                        continue;
                    };
                    let sec_addr = outsecs[p.out_sec as usize].addr;
                    // Relaxation moved this section's bytes about: a
                    // surviving record points at where its instruction ended
                    // up, and a record whose instruction is gone is dropped.
                    let sec_dels = deletions.section(fi as u32, shndx as u32);
                    for rela in obj.relas_for(shndx)? {
                        if sec_dels.is_some_and(|sd| sd.erased(rela.r_offset)) {
                            continue;
                        }
                        let r_offset = match sec_dels {
                            Some(sd) => sd.remap(rela.r_offset),
                            None => rela.r_offset,
                        };
                        // A call whose `jalr` relaxation removed is a `jal`
                        // now, and that is what the record has to say: a
                        // consumer applying a CALL_PLT to a single
                        // instruction would write over what follows it.
                        let rtype = match rela.rtype() {
                            t @ (R_RISCV_CALL | R_RISCV_CALL_PLT)
                                if sec_dels.is_some_and(|sd| sd.deleted_at(rela.r_offset + 4)) =>
                            {
                                let _ = t;
                                R_RISCV_JAL
                            }
                            t => t,
                        };
                        let si = rela.sym() as usize;
                        let (sym, extra) = if si == 0 {
                            (0, 0)
                        } else if si < obj.first_global {
                            let local = &obj.symbols[si];
                            let target = obj
                                .sym_real_shndx(si)
                                .and_then(|t| placements[fi].get(t as usize));
                            // Where a reference into a merged section ended
                            // up: the fragment map answers it, and the record
                            // names the output section plus that offset.
                            let merged = |in_off: i64| -> Option<(u32, i64)> {
                                let tp = target?;
                                let fm = &merge[tp.offset as usize];
                                let addr = fm.map_addr(&outsecs, in_off.max(0) as u64).ok()?;
                                Some((
                                    section_sym[fm.outsec as usize],
                                    addr as i64 - outsecs[fm.outsec as usize].addr as i64,
                                ))
                            };
                            let in_merge = target.is_some_and(|tp| tp.out_sec == MERGE_SEC);
                            let plain = target.filter(|tp| tp.out_sec < MERGE_SEC);
                            if local.sym_type() == STT_SECTION {
                                if in_merge {
                                    // A section symbol's addend IS the offset
                                    // into the section, so the mapping
                                    // consumes it and the record carries the
                                    // fragment's own place instead.
                                    match merged(local.st_value as i64 + rela.r_addend) {
                                        Some((sym, off)) => (sym, off - rela.r_addend),
                                        None => (0, 0),
                                    }
                                } else {
                                    match plain {
                                        Some(tp) => {
                                            (section_sym[tp.out_sec as usize], tp.offset as i64)
                                        }
                                        None => (0, 0),
                                    }
                                }
                            } else {
                                // A local that survived into the symbol table
                                // keeps its own name; one that did not (a
                                // compiler temporary) is described by its
                                // section and its offset within it.
                                match local_idxs
                                    .get(fi)
                                    .and_then(|idxs| idxs.binary_search(&(si as u32)).ok())
                                {
                                    Some(pos) => (local_base[fi] + pos as u32, 0),
                                    None if in_merge => {
                                        merged(local.st_value as i64).unwrap_or((0, 0))
                                    }
                                    None => match plain {
                                        Some(tp) => (
                                            section_sym[tp.out_sec as usize],
                                            tp.offset as i64 + local.st_value as i64,
                                        ),
                                        None => (0, 0),
                                    },
                                }
                            }
                        } else {
                            let gidx = resolution.file_globals[fi][si - obj.first_global];
                            (global_sym[gidx as usize], 0)
                        };
                        buckets[slot].push(Rela {
                            r_offset: sec_addr + p.offset + r_offset,
                            r_info: ((sym as u64) << 32) | rtype as u64,
                            r_addend: rela.r_addend + extra,
                        });
                    }
                }
                Ok(buckets)
            }),
        )?;
        // Concatenate each bucket in command-line order, which is the order
        // ld emits them in.
        for (slot, &(rela_sec, target, count)) in emit_reloc_secs.iter().enumerate() {
            let mut entries: Vec<Rela> = Vec::with_capacity(count);
            for file in &per_file {
                entries.extend_from_slice(&file[slot]);
            }
            emit_relocs.push((rela_sec, target, entries));
        }
        local_chunks.push(Box::leak(section_syms.into_boxed_slice()));
        local_idxs.push(&[]);
    }
    let symtab = SymtabPlan {
        local_chunks,
        global_syms,
        local_idxs,
        global_origins,
    };

    // Raw resolver addresses for the IRELATIVE records (the canonical
    // values above point at the stubs, deliberately).
    let iplt_resolvers: Vec<u64> = iplt
        .keys
        .iter()
        .map(|key| -> Result<u64> {
            let (file, sym_idx) = match *key {
                GotTarget::Global(gidx) => match resolution.globals[gidx as usize].def {
                    bald_resolve::Definition::Section(r) => (r.file, r.sym),
                    _ => bail!("ifunc symbol without a definition"),
                },
                GotTarget::Local(f, s) => (f, s),
            };
            let obj = &files[file as usize];
            let placed = obj
                .sym_real_shndx(sym_idx as usize)
                .and_then(|x| placements[file as usize].get(x as usize).map(|p| (x, p)));
            section_sym_value(
                obj,
                file,
                sym_idx as usize,
                placed,
                &outsecs,
                &merge,
                deletions,
            )
        })
        .collect::<Result<_>>()?;

    let entry_addr = match resolution.lookup(entry.as_bytes()) {
        Some(g) => g.value,
        // A shared library has no entry point; an executable requires one.
        None if shared => 0,
        None => bail!("entry symbol {entry} is not defined"),
    };

    // Flatten the GOT's per-global `Addr` offsets into a gidx-indexed table so
    // the apply pass resolves the common GOTPCREL-slot case with an indexed
    // load rather than re-hashing a `GotEntry` per relocation.
    let got_addr_off_global = got.global_addr_offsets(resolution.globals.len());

    // Now that every section has an address, each run of notes becomes the
    // segment that makes it reachable.
    let note_segs: Vec<(u64, u64, u64, u64)> = note_groups
        .iter()
        .map(|&(first, last)| {
            let start = &outsecs[order[first] as usize];
            let end = &outsecs[order[last] as usize];
            (
                start.offset,
                start.addr,
                end.addr + end.size - start.addr,
                start.align.max(1),
            )
        })
        .collect();
    Ok(Layout {
        arch,
        e_flags: opts.e_flags,
        gnu_osabi: opts.gnu_osabi,
        icf_folded: folds.iter().map(|&(fs, _)| fs).collect(),
        outsecs,
        order,
        placements,
        segments,
        got,
        got_sec,
        got_addr,
        got_base,
        got_addr_off_global,
        eh,
        eh_sec,
        eh_hdr_sec,
        merge,
        merge_inputs,
        merge_writes,
        iplt,
        iplt_addr,
        igot_addr,
        iplt_resolvers,
        abs64_sites,
        global_flags,
        iplt_sec,
        igot_sec,
        rela_iplt_sec,
        dynamic: dyn_info,
        base,
        page,
        // `pie` here means "base-0 ET_DYN needing RELATIVE relocs" — true for
        // both a PIE executable and a shared library.
        pie: pic,
        tls,
        tp_addr,
        gp_addr,
        file_data_end,
        phnum,
        script_writes,
        script_phdrs,
        script_regions,
        emit_relocs,
        values,
        symtab,
        merge_sym,
        many_merge_frags,
        entry_addr,
        stack_exec,
        link_order_targets,
        note_segs,
        load_align: if one_segment { 1 } else { page },
        no_section_headers: opts.no_section_headers,
        stack_size: opts.stack_size.unwrap_or(0),
        build_id_sec,
        build_id: opts.build_id.clone(),
        package_note_sec,
        memtag_note_sec,
        // mode | heap<<2 | stack<<3, the descriptor Android's loader reads.
        android_relr_tags: opts.android_relr_tags,
        gnu_unique: opts.gnu_unique,
        memtag_bits: opts.memtag_mode.map_or(0, |m| {
            m.bits() | u32::from(opts.memtag_heap) << 2 | u32::from(opts.memtag_stack) << 3
        }),
        package_metadata: opts.package_metadata.clone(),
        gnu_property_sec,
        gnu_properties,
        riscv_attributes_sec,
        riscv_attributes,
        relro_addr,
        relro_offset,
        relro_size,
        shared,
        is_pie_exe: pie && !shared,
        deletions: deletions.clone(),
        veneers: Vec::new(),
        veneer_route: FxHashMap::default(),
    })
}

/// Which globals a relocation names, by resolution index.
///
/// Only `--retain-symbols-file` under `--emit-relocs` asks: the trimmed
/// symbol table still has to be able to describe every record it keeps.
fn relocation_globals(
    files: &[FileRef],
    placements: &[&'static mut [Placement]],
    resolution: &bald_resolve::Resolution,
) -> Result<Vec<bool>> {
    let per_file: Vec<Vec<u32>> =
        bald_input::par_collect_ok(files.par_iter().enumerate().map(|(fi, obj)| -> Result<_> {
            let mut named = Vec::new();
            for (shndx, p) in placements[fi].iter().enumerate() {
                if p.out_sec == DROPPED {
                    continue;
                }
                for rela in obj.relas_for(shndx)? {
                    let si = rela.sym() as usize;
                    if si >= obj.first_global {
                        named.push(resolution.file_globals[fi][si - obj.first_global]);
                    }
                }
            }
            Ok(named)
        }))?;
    let mut needed = vec![false; resolution.globals.len()];
    for file in &per_file {
        for &gidx in file {
            needed[gidx as usize] = true;
        }
    }
    Ok(needed)
}

/// Which `PROVIDE` names the link actually defined.
///
/// A PROVIDE defines a symbol only if something referenced it and nothing
/// else did, and the one that does not take effect is never evaluated —
/// which is the difference between reading a script that says
/// `PROVIDE(__ref_stack_chk_guard = __stack_chk_guard)` in a configuration
/// with neither symbol, and failing on it.
fn provided_syms(sc: &bald_script::Sections, resolution: &Resolution) -> FxHashSet<Vec<u8>> {
    sc.symbols()
        .iter()
        .filter(|(_, provide, _)| *provide)
        .filter(|(name, _, _)| {
            resolution
                .lookup(name.as_bytes())
                .is_some_and(|g| matches!(g.def, Definition::LinkerDefined))
        })
        .map(|(name, _, _)| name.as_bytes().to_vec())
        .collect()
}

/// Runs of allocated notes that share one PT_NOTE, as index ranges into the
/// section order.
///
/// A note nobody can find is not a note: `.note.package` is read by a crash
/// handler walking the program headers of a core dump, the ABI tag by the
/// loader, and a stripped image has no section headers to look through at
/// all. ld covers them with PT_NOTE segments and so does bald. Notes that
/// disagree on alignment go in separate segments — a consumer walks a
/// segment at its `p_align`, so a run at 8 cannot be read as one at 4 —
/// which is why a glibc link comes out with two of them.
fn note_groups(outsecs: &[OutputSection], order: &[u32]) -> Vec<(usize, usize)> {
    let mut groups: Vec<(usize, usize)> = Vec::new();
    for (pos, &i) in order.iter().enumerate() {
        let osec = &outsecs[i as usize];
        if osec.sh_type != SHT_NOTE || osec.flags & SHF_ALLOC == 0 || osec.size == 0 {
            continue;
        }
        match groups.last_mut() {
            // Adjacent in the order and equally aligned: one segment. The
            // gap between them is the alignment padding, which the note
            // walker skips the same way it skips a note's own padding.
            Some(last)
                if last.1 + 1 == pos && outsecs[order[last.1] as usize].align == osec.align =>
            {
                last.1 = pos
            }
            _ => groups.push((pos, pos)),
        }
    }
    groups
}

/// Resolve globals in parallel while keeping the rare malformed-input error
/// off Rayon's per-item result plumbing.
#[inline]
fn collect_global_records<T, F>(
    globals: &mut [bald_resolve::Global],
    resolve: F,
) -> Result<Vec<Option<T>>>
where
    T: Send,
    F: Fn(usize, &mut bald_resolve::Global) -> Result<Option<T>> + Sync,
{
    let err = std::sync::Mutex::new(None);
    let records = globals
        .par_iter_mut()
        .enumerate()
        .map(|(gidx, global)| match resolve(gidx, global) {
            Ok(record) => record,
            Err(e) => {
                *err.lock().unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(e);
                None
            }
        })
        .collect();
    if let Some(e) = err.into_inner().unwrap() {
        return Err(e);
    }
    Ok(records)
}

/// Stable parallel compaction shared by the general global-symbol record and
/// the narrower giant-table record. `split` projects either representation to
/// the final symbol plus its optional incremental-cache origin.
#[inline]
fn compact_global_records<T, F>(
    records: &[Option<T>],
    record_origins: bool,
    split: F,
) -> CompactedGlobalRecords
where
    T: Copy + Sync,
    F: Fn(T) -> (NamedSymbol, CachedSymbolOrigin) + Sync,
{
    const CCHUNK: usize = 4096;
    let counts: Vec<usize> = records
        .par_chunks(CCHUNK)
        .map(|c| c.iter().filter(|o| o.is_some()).count())
        .collect();
    let mut starts: Vec<usize> = Vec::with_capacity(counts.len());
    let mut acc = 0usize;
    for &count in &counts {
        starts.push(acc);
        acc += count;
    }
    let n_globals = acc;
    let mut syms: Vec<NamedSymbol> = Vec::with_capacity(n_globals);
    let mut origins: Vec<CachedSymbolOrigin> =
        Vec::with_capacity(if record_origins { n_globals } else { 0 });
    struct GlobView(*mut NamedSymbol, *mut CachedSymbolOrigin);
    // SAFETY: each parallel chunk owns a distinct run determined by the
    // prefix sums; no workers overlap.
    unsafe impl Sync for GlobView {}
    impl GlobView {
        fn ptrs(&self) -> (*mut NamedSymbol, *mut CachedSymbolOrigin) {
            (self.0, self.1)
        }
    }
    let view = GlobView(syms.as_mut_ptr(), origins.as_mut_ptr());
    records
        .par_chunks(CCHUNK)
        .zip(starts.par_iter())
        .for_each(|(chunk, &start)| {
            let (symp, originp) = view.ptrs();
            for (i, entry) in (start..).zip(chunk.iter().flatten()) {
                let (sym, origin) = split(*entry);
                // SAFETY: i stays inside this chunk's reserved run, and the
                // runs are disjoint.
                unsafe {
                    symp.add(i).write(sym);
                    if record_origins {
                        originp.add(i).write(origin);
                    }
                }
            }
        });
    // SAFETY: every slot below n_globals was initialized exactly once above
    // (origins only when their vector reserved matching space).
    unsafe {
        syms.set_len(n_globals);
        if record_origins {
            origins.set_len(n_globals);
        }
    }
    (syms, origins)
}

// Callers already need the effective section and its placement for dropped,
// merge, or symtab handling. Passing that matched pair through keeps this hot
// helper from decoding the section index and indexing the placement table a
// second time for every defined symbol.
fn section_sym_value(
    obj: &ObjectFile,
    file_idx: u32,
    sym_idx: usize,
    placed: Option<(u32, &Placement)>,
    outsecs: &[OutputSection],
    merge: &[FragMap],
    deletions: &Deletions,
) -> Result<u64> {
    let sym = &obj.symbols[sym_idx];
    if sym.is_abs() {
        return Ok(sym.st_value);
    }
    let (shndx, p) = match placed {
        Some((x, p)) => (x as usize, p),
        _ => {
            // Copied to a local: `sym` is a packed ELF record, so the field
            // cannot be borrowed (which formatting would do).
            let shndx = sym.st_shndx;
            bail!("unsupported section index {shndx}")
        }
    };
    if p.out_sec == MERGE_SEC {
        let fm = &merge[p.offset as usize];
        // Every non-empty mergeable input starts with a fragment at offset
        // zero. Section symbols name that offset, so answer the overwhelmingly
        // common zero value directly and keep the fragment radix lazy until a
        // caller actually needs an arbitrary offset.
        if sym.st_value == 0
            && let Some(f) = fm.fragments().first()
            && f.in_off == 0
            && f.len != 0
        {
            return Ok(outsecs[fm.outsec as usize].addr + f.out_off as u64);
        }
        // A named symbol can point inside a tiny merge section. A direct walk
        // is cheaper than allocating a radix solely to choose between one or
        // a handful of fragments.
        if fm.fragments().len() <= 16
            && let Some(f) = fm
                .fragments()
                .iter()
                .rev()
                .find(|f| f.in_off as u64 <= sym.st_value)
        {
            let delta = sym.st_value - f.in_off as u64;
            if delta < f.len as u64 {
                return Ok(outsecs[fm.outsec as usize].addr + f.out_off as u64 + delta);
            }
        }
        return fm.map_addr(outsecs, sym.st_value);
    }
    if p.out_sec == DROPPED || p.out_sec == EH_FRAME_SEC {
        bail!(
            "symbol defined in discarded section {}",
            String::from_utf8_lossy(obj.section_name(&obj.sections[shndx]))
        );
    }
    let osec = &outsecs[p.out_sec as usize];
    // A symbol's position within a relaxed section moves down by the bytes
    // deleted before it (identity for every non-relaxed section).
    Ok(osec.addr + p.offset + deletions.remap(file_idx, shndx as u32, sym.st_value))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn final_elf_header_counts_stop_before_reserved_encodings() {
        let max_direct_sections = usize::from(SHN_LORESERVE) - 1;
        assert!(validate_elf_header_counts(max_direct_sections - 4, 1, false).is_ok());
        assert!(validate_elf_header_counts(max_direct_sections - 3, 1, false).is_err());

        assert!(validate_elf_header_counts(1, u64::from(u16::MAX) - 1, false).is_ok());
        assert!(validate_elf_header_counts(1, u64::from(u16::MAX), false).is_err());
    }

    #[test]
    fn headerless_output_does_not_need_a_section_count() {
        assert!(validate_elf_header_counts(usize::MAX, 1, true).is_ok());
    }
}
