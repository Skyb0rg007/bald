//! Layout phase 3 and driver: order sections into segments, assign virtual
//! addresses and file offsets, place the TLS template, resolve every symbol
//! value, and assemble the final Layout.

use anyhow::Result;
use bald_error::{ErrorKind, ResultExt as _};

use bald_elf::{Arch, SHF_ALLOC, SHT_PROGBITS};
use bald_input_storage::LinkStorage;
use bald_input_types::{FileRef, SectionFold};
use bald_layout_assign::assign_addresses;
#[cfg(test)]
use bald_layout_assign_sections::validate_elf_program_header_count;
use bald_resolve_types::Resolution;

use bald_layout_merge_types::MergeRoot;
use bald_layout_options::Options;
use bald_layout_types::{Deletions, Layout};

use bald_layout_relax as relax;
use bald_layout_veneer as veneer;

/// Translate the root linker configuration at the orchestration boundary;
/// binning itself never receives the unrelated layout options.
pub fn bin_options<'a, 'opts>(opts: &'a Options<'opts>) -> bald_layout_bin_core::BinOptions<'a>
where
    'opts: 'a,
{
    bald_layout_bin_core::BinOptions {
        strip_debug: opts.sections.strip_debug,
        execstack: opts.image.execstack,
        relocatable: opts.image.relocatable,
        script: opts.script.sections,
        unique: opts.sections.unique.as_ref(),
        unique_orphans: opts.sections.unique_orphans,
        incremental: opts.image.incremental,
        page_size: opts.target.page_size,
    }
}

pub fn bin_finish_options<'opts>(
    opts: &Options<'opts>,
) -> bald_layout_bin::BinFinishOptions<'opts> {
    bald_layout_bin::BinFinishOptions {
        relocatable: opts.image.relocatable,
        script: opts.script.sections,
        build_id: opts.image.build_id,
        symbol_order: opts.symbols.symbol_order,
        warn_symbol_ordering: opts.symbols.warn_symbol_ordering,
        call_graph_profile_sort: opts.sections.call_graph_profile_sort,
        call_graph_order: opts.sections.call_graph_order,
        print_symbol_order: opts.sections.print_symbol_order,
        section_order: opts.sections.section_order,
        gc_sections: opts.sections.gc_sections,
        force_common: opts.script.force_common,
        package_metadata: opts.image.package_metadata,
        memtag_mode: opts.image.memtag_mode,
        memtag_heap: opts.image.memtag_heap,
        memtag_stack: opts.image.memtag_stack,
    }
}

fn assign_options<'opts>(opts: &Options<'opts>) -> bald_layout_assign::AssignOptions<'opts> {
    bald_layout_assign::AssignOptions {
        sections: bald_layout_assign_sections::SectionOptions {
            arch: opts.target.arch,
            pie: opts.image.pie,
            relro: opts.dynamic.relro,
            shared: opts.image.shared,
            page_size: opts.target.page_size,
            image_base: opts.image.image_base,
            emit_relocs: opts.sections.emit_relocs,
            script: opts.script.sections,
            orphan_handling: opts.script.orphan_handling,
            magic: opts.image.magic,
            rosegment: opts.image.rosegment,
            section_start: opts.script.section_start,
            execute_only: opts.image.execute_only,
            spare_program_headers: opts.image.spare_program_headers,
            now: opts.dynamic.now,
            check_sections: opts.image.check_sections,
        },
        finish: bald_layout_assign_finish::FinishOptions {
            arch: opts.target.arch,
            entry: opts.image.entry,
            pie: opts.image.pie,
            shared: opts.image.shared,
            e_flags: opts.target.e_flags,
            gnu_osabi: opts.target.gnu_osabi,
            no_section_headers: opts.image.no_section_headers,
            stack_size: opts.image.stack_size,
            android_relr_tags: opts.dynamic.android_relr_tags,
            gnu_unique: opts.symbols.gnu_unique,
        },
        relax_gp: opts.target.relax_gp,
        strip_all: opts.sections.strip_all,
        emit_relocs: opts.sections.emit_relocs,
        discard_locals: opts.sections.discard_locals,
        retain_symbols: opts.symbols.retain_symbols,
    }
}

fn dynamic_options<'a, 'opts>(
    opts: &'a Options<'opts>,
    scan: bald_layout_dyn_scan::ScanOptions<'a>,
) -> bald_layout_dyn::DynamicOptions<'a>
where
    'opts: 'a,
{
    bald_layout_dyn::DynamicOptions {
        scan,
        selection: bald_layout_dyn_select::SelectionOptions {
            order: bald_layout_dyn_select::InputOrder {
                positional: opts.dynamic.positional_input_order,
                file_positions: opts.dynamic.file_input_indices,
                dso_positions: opts.dynamic.dso_input_indices,
            },
            unresolved: bald_layout_dyn_select::UnresolvedPolicy {
                shared: opts.image.shared,
                no_undefined: opts.dynamic.no_undefined,
                unresolved: opts.dynamic.unresolved,
                allow_shlib_undefined: opts.dynamic.allow_shlib_undefined,
            },
        },
        info: bald_layout_dyn_info::DynInfoOptions {
            arch: opts.target.arch,
            shared: opts.image.shared,
            export_dynamic: opts.dynamic.export_dynamic,
            hash_style: opts.dynamic.hash_style,
            soname: opts.dynamic.soname,
            output_basename: opts.dynamic.output_basename,
            rpath: opts.dynamic.rpath,
            audit: opts.dynamic.audit.as_deref(),
            depaudit: opts.dynamic.depaudit.as_deref(),
            filter: opts.dynamic.filter,
            auxiliary: opts.dynamic.auxiliary,
            version_script: opts.symbols.version_script,
        },
        output: bald_layout_dyn::DynamicOutputOptions {
            arch: opts.target.arch,
            shared: opts.image.shared,
            pie: opts.image.pie,
            interp: opts.dynamic.interp,
            hash_style: opts.dynamic.hash_style,
            android_relr_tags: opts.dynamic.android_relr_tags,
            init: opts.dynamic.init,
            fini: opts.dynamic.fini,
            bind_now: opts.dynamic.now && opts.dynamic.relro,
            symbolic: opts.image.shared
                && opts.symbols.bsymbolic == bald_args_elf::Bsymbolic::All
                && opts.symbols.dynamic_list.is_none(),
            dt_flags_1: opts.dynamic.dt_flags_1,
            dt_flags: opts.dynamic.dt_flags,
            spare_dynamic_tags: opts.dynamic.spare_dynamic_tags,
        },
        script: opts.script.sections,
        pack_relative_relocs: opts.dynamic.pack_relative_relocs,
    }
}

struct BuildOptions<'a> {
    bin_core: bald_layout_bin_core::BinOptions<'a>,
    bin_finish: bald_layout_bin::BinFinishOptions<'a>,
    scan: bald_layout_dyn_scan::ScanOptions<'a>,
    dynamic: bald_layout_dyn::DynamicOptions<'a>,
    assign: bald_layout_assign::AssignOptions<'a>,
    eh_frame_hdr: bool,
}

fn build_options<'a, 'opts>(opts: &'a Options<'opts>) -> BuildOptions<'a>
where
    'opts: 'a,
{
    let scan = bald_layout_dyn_scan::ScanOptions {
        arch: opts.target.arch,
        pie: opts.image.pie,
        prepare: bald_layout_dyn_scan::ScanPrepareOptions {
            shared: opts.image.shared,
            export_dynamic: opts.dynamic.export_dynamic,
            version_script: opts.symbols.version_script,
            dynamic_list: opts.symbols.dynamic_list,
            dynamic_list_symbolic: opts.symbols.dynamic_list_symbolic,
            dynamic_data: opts.symbols.dynamic_data,
            no_undefined_version: opts.symbols.no_undefined_version,
            bsymbolic: opts.symbols.bsymbolic,
            exclude_libs: opts.symbols.exclude_libs,
            excluded_lto_symbols: opts.symbols.excluded_lto_symbols,
        },
    };
    BuildOptions {
        bin_core: bin_options(opts),
        bin_finish: bin_finish_options(opts),
        scan,
        dynamic: dynamic_options(opts, scan),
        assign: assign_options(opts),
        eh_frame_hdr: opts.sections.eh_frame_hdr,
    }
}

fn relax_state<'a, 'link>(layout: &'a Layout<'link>) -> relax::RelaxLayout<'a, 'link> {
    relax::RelaxLayout {
        outsecs: &layout.sections.outsecs,
        placements: &layout.sections.placements,
        values: &layout.symbols.values,
        gp_addr: layout.synthetic.gp_addr,
        tp_addr: layout.synthetic.tp_addr,
    }
}

/// Immutable inputs shared by every pass of one layout computation.
#[derive(Clone, Copy)]
pub struct LayoutInputs<'a, 'opts, 'link> {
    pub storage: &'link LinkStorage,
    pub output_transaction: &'a bald_output_io::OutputTransaction,
    pub files: &'a [FileRef<'link>],
    pub dsos: &'a [bald_dynamic::SharedObject<'link>],
    pub discarded: &'a [Option<Vec<bool>>],
    pub options: &'a Options<'opts>,
    pub merge_roots: Option<&'a [MergeRoot]>,
    pub folds: &'a [SectionFold],
}

#[derive(Clone, Copy)]
struct BuildInputs<'a, 'link> {
    storage: &'link LinkStorage,
    output_transaction: &'a bald_output_io::OutputTransaction,
    files: &'a [FileRef<'link>],
    dsos: &'a [bald_dynamic::SharedObject<'link>],
    discarded: &'a [Option<Vec<bool>>],
    merge_roots: Option<&'a [MergeRoot]>,
    folds: &'a [SectionFold],
}

#[derive(Clone, Copy)]
struct RetryOptions {
    arch: Arch,
    relax: bool,
    aarch64_branch_range: i64,
}

struct LayoutPlan<'a, 'link> {
    build_inputs: BuildInputs<'a, 'link>,
    build_options: BuildOptions<'a>,
    retry: RetryOptions,
}

fn layout_plan<'a, 'opts, 'link>(inputs: LayoutInputs<'a, 'opts, 'link>) -> LayoutPlan<'a, 'link>
where
    'opts: 'a,
{
    LayoutPlan {
        build_inputs: BuildInputs {
            storage: inputs.storage,
            output_transaction: inputs.output_transaction,
            files: inputs.files,
            dsos: inputs.dsos,
            discarded: inputs.discarded,
            merge_roots: inputs.merge_roots,
            folds: inputs.folds,
        },
        build_options: build_options(inputs.options),
        retry: RetryOptions {
            arch: inputs.options.target.arch,
            relax: inputs.options.target.relax,
            aarch64_branch_range: inputs.options.target.aarch64_branch_range,
        },
    }
}

/// Layout entry. When `-z pack-relative-relocs` is set, relative dynamic
/// relocations pack into `.relr.dyn` — whose encoded size depends on the
/// addresses it encodes, which its own size shifts (it precedes every
/// relative-reloc target in the one RW segment). That circularity resolves
/// by a two-pass: `.relr.dyn` sized 0 for pass 1 gives the correct encoded
/// WORD COUNT (invariant under the uniform shift its real size imposes),
/// then pass 2 sizes it exactly and re-lays-out. The non-RELR path is a
/// single `compute_inner` call. The size hint is explicit pass state rather
/// than mutable configuration, so the shared `LayoutInputs` remains immutable
/// and independent layout computations cannot interfere with one another.
pub fn compute<'link>(
    diagnostics: &bald_args_diagnostics::Diagnostics,
    cache: bald_input_cache_state::CacheRecorder<'link>,
    inputs: LayoutInputs<'_, '_, 'link>,
    resolution: &mut Resolution<'link>,
    pre: Option<bald_layout_bin_types::PreLayout<'link>>,
) -> bald_error::Result<Layout<'link>> {
    compute_impl(diagnostics, cache, inputs, resolution, pre).with_kind(ErrorKind::MalformedInput)
}

fn compute_impl<'link>(
    diagnostics: &bald_args_diagnostics::Diagnostics,
    cache: bald_input_cache_state::CacheRecorder<'link>,
    inputs: LayoutInputs<'_, '_, 'link>,
    resolution: &mut Resolution<'link>,
    pre: Option<bald_layout_bin_types::PreLayout<'link>>,
) -> Result<Layout<'link>> {
    let pack_relative_relocs = inputs.options.dynamic.pack_relative_relocs;
    let plan = layout_plan(inputs);
    let l0 = compute_inner(diagnostics, cache, &plan, resolution, pre, 0)?;
    let Some(dynamic) = &l0.dynamic.info else {
        return Ok(l0);
    };
    if !pack_relative_relocs || dynamic.layout.relr_dyn_sec.is_none() {
        return Ok(l0);
    }
    let mut addrs = bald_reloc::relr_addresses(
        plan.build_inputs.files,
        resolution,
        bald_reloc::RelrLayout {
            outsecs: &l0.sections.outsecs,
            placements: &l0.sections.placements,
            got: &l0.synthetic.got,
            got_addr: l0.synthetic.got_addr,
            abs64_sites: &l0.relocations.abs64_sites,
            global_flags: &l0.relocations.global_flags,
            glob_dat: &dynamic.metadata.glob_dat,
            pie: l0.image.pie,
        },
    )?;
    let relr_bytes = bald_elf_relr::encode_relr(&mut addrs).len() as u64 * 8;
    // Pass 2: size `.relr.dyn` exactly (shift-invariant word count from pass
    // 1) and re-lay-out. `pre` was consumed by pass 1, so rebuild from scratch.
    compute_inner(diagnostics, cache, &plan, resolution, None, relr_bytes)
}

fn compute_inner<'link>(
    diagnostics: &bald_args_diagnostics::Diagnostics,
    cache: bald_input_cache_state::CacheRecorder<'link>,
    plan: &LayoutPlan<'_, 'link>,
    resolution: &mut Resolution<'link>,
    pre: Option<bald_layout_bin_types::PreLayout<'link>>,
    relr_size_hint: u64,
) -> Result<Layout<'link>> {
    let files = plan.build_inputs.files;
    let retry = plan.retry;
    // Fast path: lay out once, with no relaxation or range-extension thunks.
    // The vast majority of links (and every x86-64 link) end here. Only this
    // first pass may consume precomputed layout work (built concurrently
    // with resolution in main) — relax/thunk re-layouts change its inputs.
    let layout = build(
        diagnostics,
        cache,
        &plan.build_inputs,
        &plan.build_options,
        resolution,
        None,
        Deletions::default(),
        pre,
        relr_size_hint,
    )?;
    if retry.arch == Arch::Riscv64 {
        return match retry.relax {
            true => relax_layout(
                diagnostics,
                cache,
                &plan.build_inputs,
                &plan.build_options,
                resolution,
                layout,
                relr_size_hint,
            ),
            false => Ok(layout),
        };
    }
    if retry.arch != Arch::Aarch64 {
        return Ok(layout);
    }
    let range = retry.aarch64_branch_range;
    if veneer::scan(
        files,
        veneer::VeneerLayout {
            outsecs: &layout.sections.outsecs,
            placements: &layout.sections.placements,
            values: &layout.symbols.values,
        },
        range,
    )?
    .is_empty()
    {
        return Ok(layout);
    }

    // Some CALL26/JUMP26 lands beyond ±128 MB: distribute thunk islands
    // through .text and grow them until the routing stabilizes. Islands only
    // ever gain slots, so this converges; the bound guards against a
    // pathological non-convergence.
    let Some(text) = veneer::text_sec(&layout.sections.outsecs) else {
        // No .text to host islands — re-run so the scan reports the branch.
        return Ok(layout);
    };
    let positions = veneer::candidates(&layout.sections.outsecs, &layout.sections.placements, text);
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
        let mut layout = build(
            diagnostics,
            cache,
            &plan.build_inputs,
            &plan.build_options,
            resolution,
            Some(&islands),
            Deletions::default(),
            None,
            relr_size_hint,
        )?;
        let r = veneer::route(
            files,
            veneer::VeneerLayout {
                outsecs: &layout.sections.outsecs,
                placements: &layout.sections.placements,
                values: &layout.symbols.values,
            },
            range,
            text,
            &positions,
            &counts,
        )?;
        if r.counts
            .iter()
            .zip(&counts)
            .all(|(routed, built)| routed <= built)
        {
            veneer::finalize(
                layout.sections.outsecs[text.index()].addr,
                &mut layout.relocations.veneers,
                &mut layout.relocations.veneer_route,
                &positions,
                &counts,
                &r,
                range,
            )?;
            return Ok(layout);
        }
        for (c, routed) in counts.iter_mut().zip(&r.counts) {
            *c = (*c).max(*routed);
        }
    }
    Err(bald_error::internal(
        "aarch64 range-extension thunk layout did not converge",
    ))
}

/// riscv64: relax the layout by deleting now-unnecessary instruction bytes,
/// re-laying-out until the deletion set stops growing. Monotonic (relaxation
/// only removes bytes, which can only enable more), so it converges quickly;
/// the fast path already produced a correct unrelaxed layout, returned as-is
/// when nothing relaxes.
fn relax_layout<'link>(
    diagnostics: &bald_args_diagnostics::Diagnostics,
    cache: bald_input_cache_state::CacheRecorder<'link>,
    inputs: &BuildInputs<'_, 'link>,
    options: &BuildOptions<'_>,
    resolution: &mut Resolution<'link>,
    unrelaxed: Layout<'link>,
    relr_size_hint: u64,
) -> Result<Layout<'link>> {
    // ICF folding is not supported on RISC-V; keep re-layout passes explicitly
    // fold-free rather than relying on the caller's current architecture gate.
    let mut inputs = *inputs;
    inputs.folds = &[];
    let files = inputs.files;
    let mut dels = relax::plan(files, relax_state(&unrelaxed))?;
    if dels.is_empty() {
        return Ok(unrelaxed);
    }
    let mut prev_total = None;
    for _ in 0..16 {
        let layout = build(
            diagnostics,
            cache,
            &inputs,
            options,
            resolution,
            None,
            dels,
            None,
            relr_size_hint,
        )?;
        let next = relax::plan(files, relax_state(&layout))?;
        let total = next.deletion_count();
        if next == layout.relocations.deletions {
            return Ok(layout);
        }
        // Guard against a pathological oscillation (should never happen —
        // deletions grow monotonically).
        if prev_total == Some(total) && total == layout.relocations.deletions.deletion_count() {
            return Ok(layout);
        }
        prev_total = Some(total);
        dels = next;
    }
    // Converged-enough: rebuild once more with the final set.
    build(
        diagnostics,
        cache,
        &inputs,
        options,
        resolution,
        None,
        dels,
        None,
        relr_size_hint,
    )
}

/// One full layout pass. `islands` opens thunk-island gaps in `.text` at the
/// given per-boundary slot counts (present only while resolving out-of-range
/// branches; the fast path passes None and adds nothing).
#[expect(
    clippy::too_many_arguments,
    reason = "the layout phase boundary keeps independent retry state explicit"
)]
fn build<'link>(
    diagnostics: &bald_args_diagnostics::Diagnostics,
    cache: bald_input_cache_state::CacheRecorder<'link>,
    inputs: &BuildInputs<'_, 'link>,
    options: &BuildOptions<'_>,
    resolution: &mut Resolution<'link>,
    islands: Option<&veneer::Islands>,
    deletions: Deletions,
    pre: Option<bald_layout_bin_types::PreLayout<'link>>,
    relr_size_hint: u64,
) -> Result<Layout<'link>> {
    let BuildInputs {
        storage,
        output_transaction,
        files,
        dsos,
        discarded,
        merge_roots,
        folds,
    } = *inputs;
    let bin_core = options.bin_core;
    let bin_finish = options.bin_finish;
    let scan_options = options.scan;
    let dynamic_options = options.dynamic;
    let assign_options = options.assign;
    let eh_frame_hdr = options.eh_frame_hdr;
    let bin_inputs = bald_layout_bin::BinInputs {
        storage,
        output_transaction,
        diagnostics,
        cache,
        files,
        resolution,
        core_options: bin_core,
        finish_options: bin_finish,
        deletions: &deletions,
        merge_roots,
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
                Some(bald_layout_bin_types::PreLayout::Core(c)) => Ok(*c),
                Some(bald_layout_bin_types::PreLayout::Pre(pre)) => {
                    let bald_layout_bin_types::PreLayoutPrescan { class, merge } = *pre;
                    bald_layout_bin_core::bin_core(
                        storage,
                        cache,
                        files,
                        discarded,
                        bin_core,
                        &deletions,
                        Some(class),
                        Some(merge),
                    )
                }
                None => bald_layout_bin_core::bin_core(
                    storage, cache, files, discarded, bin_core, &deletions, None, None,
                ),
            },
            || bald_layout_dyn_scan::scan_prepare(files, dsos, resolution, scan_options.prepare),
        );
        let core = core?;
        let scan_prepare = scan_prepare?;
        let flags: Vec<u64> = core.outsecs.secs.iter().map(|s| s.flags).collect();
        let views: Vec<(usize, usize)> = core
            .placements
            .iter()
            .map(|p| (p.as_ptr() as usize, p.len()))
            .collect();
        let (bin_res, scan_res) = rayon::join(
            || bald_layout_bin::bin_finish(bin_inputs, core),
            || {
                bald_layout_dyn_scan::scan_pre(
                    files,
                    dsos,
                    resolution,
                    &views,
                    &flags,
                    scan_options,
                    Some(scan_prepare),
                )
            },
        );
        (bin_res?, Some(scan_res?))
    } else {
        debug_assert!(pre.is_none());
        let bin = bald_layout_bin::bin_sections(bin_inputs, discarded, None)?;
        (bin, None)
    };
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
    let (shape, eh) = rayon::join(
        || {
            bald_layout_dyn::build_dynamic_shape(
                files,
                dsos,
                resolution,
                &mut bin.outsecs,
                &bin.placements,
                dynamic_options,
                relr_size_hint,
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
    if !eh.frags.is_empty() {
        let sec = bin.outsecs.get_sec(b".eh_frame", SHF_ALLOC, SHT_PROGBITS);
        let osec = &mut bin.outsecs.secs[sec.index()];
        osec.align = osec.align.max(8);
        osec.size = eh.size;
        shape.eh_sec = Some(sec);
        // --no-eh-frame-hdr drops the search table and the PT_GNU_EH_FRAME
        // segment that points at it, leaving .eh_frame itself in place: an
        // image that supplies its own unwinder does not need the index, and
        // the phdr count below is keyed on the same Option.
        if eh_frame_hdr {
            let hdr = bin
                .outsecs
                .get_sec(b".eh_frame_hdr", SHF_ALLOC, SHT_PROGBITS);
            let osec = &mut bin.outsecs.secs[hdr.index()];
            osec.align = 4;
            // version/enc bytes (4) + eh_frame_ptr (4) + fde_count (4) + table.
            osec.size = 12 + eh.fde_count as u64 * 8;
            shape.eh_hdr_sec = Some(hdr);
        }
    }
    shape.eh = eh;
    // --icf: every phase so far treated folded sections as discarded (no
    // copy jobs, no GOT/PLT demands, duplicate FDEs dropped). From here on
    // their symbols must resolve INTO the representative: overwrite each
    // folded placement with its representative's, so address assignment,
    // symbol values, and the symtab writers need no fold awareness at all.
    // Representatives are never themselves folded, so order is free.
    for fold in folds {
        let removed = fold.removed();
        let representative = fold.representative();
        let rep = bin.placements[representative.file().index()][representative.section().index()];
        bin.placements[removed.file().index()][removed.section().index()] = rep;
    }
    assign_addresses(
        bald_layout_assign::AssignInputs {
            storage,
            diagnostics,
            files,
            options: assign_options,
            deletions,
            folds,
            incremental_recording: bald_input_cache_state::incremental_enabled(cache.read()),
        },
        resolution,
        bin,
        shape,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn final_elf_program_header_count_stops_before_pn_xnum() {
        assert!(validate_elf_program_header_count(u64::from(u16::MAX) - 1).is_ok());
        assert!(validate_elf_program_header_count(u64::from(u16::MAX)).is_err());
    }
}
