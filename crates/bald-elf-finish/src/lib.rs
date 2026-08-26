use anyhow::Result;
use bald_args_common::IcfArg;
use bald_args_elf::LinkArgs;
use bald_elf_driver_inputs::load_just_symbols;
use bald_elf_driver_state::PreparedLink;
use bald_elf_link_options::{LinkOptionsInputs, build as build_link_options};
use bald_elf_memory::{
    build_primed_route_pool, early_sparse_prepopulate_mib, late_sparse_prepopulate_mib,
    live_file_section_bytes,
};
use bald_elf_post::{post_process_debug, report_mem};
use bald_elf_reports::write_symbol_counts;
use bald_layout as layout;
use bald_output as output;
use bald_resolve as resolve;
use bald_timing::{Timer, process_cpu_secs};

pub fn finish_link_expanded(
    args: &LinkArgs<'_>,
    timer: &mut Timer,
    prepared: PreparedLink,
) -> Result<()> {
    let PreparedLink {
        undefined,
        archive_counts,
        files,
        excluded_lto_symbols,
        file_indices,
        dsos,
        dso_indices,
        merge_pipeline,
        gc_pipeline,
        mut lto,
        route_record,
        resolve_debug: rdbg,
        resolve_started: rt,
        mut layout_prepopulate,
    } = prepared;
    let total_file_bytes = files.iter().fold(0u64, |total, obj| {
        total.saturating_add(obj.data.len() as u64)
    });
    let automatic_sparse_candidate = layout_prepopulate.is_none()
        && cfg!(target_os = "linux")
        && !args.common.output.exists()
        && files.len() >= 256
        && total_file_bytes >= 96 << 20;
    let configured_sparse = std::env::var("BALD_LATE_SPARSE_PREPOPULATE_MIB")
        .ok()
        .and_then(|value| value.parse::<usize>().ok());
    let sparse_workers = rayon::current_num_threads().div_ceil(2).min(4);
    // COMDAT dedup runs after archive extraction (only live files may own a
    // group) but before resolution (discarded definitions must never enter
    // the symbol table, or vague-linkage STB_GNU_UNIQUE duplicates would be
    // reported as duplicate-symbol errors).
    // COMDAT dedup (serial, walks group signatures), resolution's phase 1
    // (parallel per-file name hashing), and the remaining gc-sections
    // precompute are mutually independent — phase 1 never reads the discard
    // masks (only phase 2 does), and the precompute's edge structure reads
    // parsed relocations, not comdat verdicts. Wide archive links prepared
    // most per-file pieces during extraction; this join assembles those pieces
    // while the other work runs. Smaller links compute the original batch here.
    // Either way, staged gc's target build never waits on the classify arm.
    // Utilisation of the prologue window (materialize + this join). An
    // overlap only pays where cores are idle — the one number that separated
    // increment 1 (extract at x2.2 cpus, paid) from rounds 102 and 106
    // (memory-bound phases, did not).
    let pro_w0 = std::time::Instant::now();
    let pro_c0 = process_cpu_secs();
    let ((discarded, phase1), gc_pre) = rayon::join(
        || {
            rayon::join(
                || {
                    let t = std::time::Instant::now();
                    let r = resolve::dedup_comdats(&files);
                    if rdbg {
                        eprintln!(
                            "main.dedup_comdats: {:.3} ms",
                            t.elapsed().as_secs_f64() * 1e3
                        );
                    }
                    r
                },
                || {
                    let t = std::time::Instant::now();
                    let r = resolve::resolve_phase1(&files, &args.wrap);
                    if rdbg {
                        eprintln!("main.phase1: {:.3} ms", t.elapsed().as_secs_f64() * 1e3);
                    }
                    r
                },
            )
        },
        || -> Option<anyhow::Result<bald_gc::GcPre>> {
            if !args.gc_sections || args.common.relocatable {
                return None;
            }
            let t = std::time::Instant::now();
            let r = match gc_pipeline {
                Some(pipeline) => bald_gc::precompute_pipelined(&files, &file_indices, pipeline),
                None => bald_gc::precompute(&files),
            };
            if rdbg {
                eprintln!(
                    "main.gc_precompute: {:.3} ms",
                    t.elapsed().as_secs_f64() * 1e3
                );
            }
            Some(r)
        },
    );
    if rdbg {
        let w = pro_w0.elapsed().as_secs_f64();
        eprintln!(
            "main.prologue_join: {:.3} ms  x{:.2} cpus",
            w * 1e3,
            if w > 0.0 {
                (process_cpu_secs() - pro_c0) / w
            } else {
                0.0
            }
        );
    }
    let mut discarded = discarded?;
    let gc_pre: Option<bald_gc::GcPre> = match gc_pre {
        Some(r) => Some(r?),
        None => None,
    };
    // With neither section GC nor ICF, COMDAT dedup above is the last pass
    // that can discard ordinary input sections. Price that exact live set now
    // and start the sparse mapping while resolve and layout are still ahead.
    // Other links retain the post-GC route below.
    let exact_early_liveness = automatic_sparse_candidate
        && configured_sparse.is_none()
        && !args.common.relocatable
        && !args.incremental
        && !args.gc_sections
        && args.common.icf == IcfArg::None;
    let early_live_file_bytes =
        exact_early_liveness.then(|| live_file_section_bytes(&files, &discarded));
    let early_sparse_mib = early_live_file_bytes.and_then(|live| {
        early_sparse_prepopulate_mib(exact_early_liveness, files.len(), total_file_bytes, live)
    });
    let mut early_sparse_prepopulate = if let Some(mib) = early_sparse_mib {
        output::LayoutPrepopulate::start_sparse(&args.common.output, mib << 20, sparse_workers)?
    } else {
        None
    };
    if rdbg {
        eprintln!(
            "main.dedup+phase1+gcpre: {:.3} ms",
            rt.elapsed().as_secs_f64() * 1e3
        );
    }
    let rpath_joined = (!args.common.rpath.is_empty()).then(|| args.common.rpath.join(":"));
    let opts = build_link_options(LinkOptionsInputs {
        args,
        files: &files,
        dsos: &dsos,
        file_indices: &file_indices,
        dso_indices: &dso_indices,
        excluded_lto_symbols: &excluded_lto_symbols,
        has_lto: lto.is_some(),
        rpath: rpath_joined.as_deref(),
    })?;
    let arch = opts.arch;
    let e_flags = opts.e_flags;
    // The whole of binning's parallel front half (classify, fold, scatter,
    // merge prescan) reads only parsed sections, the comdat masks, and the
    // options — nothing resolution produces — so it runs on the same join
    // as resolve() and fills its serial stretches. gc-sections rewrites the
    // discard masks afterwards, which would invalidate the result, so links
    // using it bin inside layout as before (relax/thunk re-layouts already
    // pass None).
    let empty_dels = bald_layout_types::Deletions::default();
    // The staged gc overlaps the mark with resolve's own tail AND the
    // classify/prescan arm: the target table is built from the phase-2 view
    // (object-file section definitions are final there), and the drain —
    // whose frontier parallelizes poorly — fills both arms' spare capacity.
    // A --defsym can override a section definition after phase 2, so links
    // carrying one take the monolithic post-resolve path instead. The gate
    // depends only on the arguments, so both join arms agree on the
    // handoff before the precompute has run.
    let fused_gc = args.gc_sections
        && !args.common.relocatable
        && args.defsyms.is_empty()
        && args.defsym_aliases.is_empty()
        && args.just_symbols.is_empty();
    // --just-symbols: another program's symbols, at the addresses it gave
    // them, without a byte of its content. They enter the link the way
    // --defsym does — as absolute definitions — because that is exactly what
    // they are.
    let just_symbols = load_just_symbols(&args.just_symbols)?;
    // Names the script assigns: resolution binds object references to them,
    // and layout gives them their values.
    let script_syms: Vec<(&str, bool, bool)> = args
        .script_sections
        .as_ref()
        .map(|sc| sc.symbols())
        .unwrap_or_default();
    let resolve_finish = |mid: resolve::ResolveMid| {
        resolve::resolve_finish(
            mid,
            resolve::ResolveInputs {
                files: &files,
                dsos: &dsos,
                // A relocatable link resolves like a shared library: undefined
                // symbols are legitimate and stay undefined in the output.
                shared: args.common.shared || args.common.relocatable,
                relocatable: args.common.relocatable,
                defsyms: &args.defsyms,
                defsym_aliases: &args.defsym_aliases,
                undefined: &undefined,
                no_undefined: args.no_undefined,
                unresolved: args.unresolved,
                undef_action: args.undef_action,
                ignore_unresolved: &args.ignore_unresolved,
                just_symbols: &just_symbols,
                script_symbols: &script_syms,
            },
        )
    };
    // The precompute finished in the pre-resolve join, so the fused gc's
    // resolve arm takes it straight from a slot the moment phase 2 is
    // done — no cross-arm handoff, no waiting on the classify arm.
    let gc_pre_slot = std::sync::Mutex::new(gc_pre);
    type ArmA = (
        Option<resolve::ResolveMid>,
        Option<resolve::Resolution>,
        Option<bald_gc::GcEarly>,
    );
    let (arm_a, pre_core) = rayon::join(
        || -> anyhow::Result<ArmA> {
            let a_t = std::time::Instant::now();
            let mid =
                resolve::resolve_mid(&files, &discarded, phase1, args.common.allow_multiple_def);
            let t_mid = a_t.elapsed();
            if !fused_gc {
                return Ok((Some(mid), None, None));
            }
            // Poison is not propagated here or anywhere else in this file: a
            // poisoned lock means another thread ALREADY panicked, and
            // unwrapping would bury that first failure under a second one.
            // Take the guard and let the original error surface.
            let gp = gc_pre_slot
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .take()
                .expect("fused gate implies the precompute ran");
            let e_t = std::time::Instant::now();
            let mut early = bald_gc::gc_early(&files, &mid, gp, &args.common.entry);
            let t_early = e_t.elapsed();
            let f_t = std::time::Instant::now();
            let (resolution_res, _) = rayon::join(
                || {
                    let t = std::time::Instant::now();
                    let r = resolve_finish(mid);
                    (r, t.elapsed())
                },
                || bald_gc::gc_drain(&mut early, &files),
            );
            let (resolution_res, t_finish) = (resolution_res.0, resolution_res.1);
            if rdbg {
                eprintln!(
                    "armA.mid: {:.3} ms  armA.gc_early: {:.3} ms  armA.finish_join: {:.3} ms  (resolve_finish {:.3})",
                    t_mid.as_secs_f64() * 1e3,
                    t_early.as_secs_f64() * 1e3,
                    f_t.elapsed().as_secs_f64() * 1e3,
                    t_finish.as_secs_f64() * 1e3
                );
            }
            if rdbg {
                eprintln!(
                    "main.finish+drain: {:.3} ms",
                    rt.elapsed().as_secs_f64() * 1e3
                );
            }
            Ok((None, Some(resolution_res?), Some(early)))
        },
        || -> anyhow::Result<Option<bald_layout_bin::PreLayout>> {
            if args.common.relocatable {
                return Ok(None);
            }
            let at = std::time::Instant::now();
            let strip_debug = args.common.strip_debug || args.common.strip_all;
            let Some(pre) = bald_layout_bin::classify_all(
                &files,
                &discarded,
                strip_debug,
                args.script_sections.as_deref(),
            )?
            else {
                return Ok(None);
            };
            if rdbg {
                eprintln!(
                    "main.arm2(classify): {:.3} ms",
                    at.elapsed().as_secs_f64() * 1e3
                );
            }
            // gc-sections rewrites the discard masks after resolve, so only
            // the name-heavy pre-pass is safe to keep; packing and the rest
            // of binning run inside layout against the final masks. Non-gc
            // links carry the whole BinCore straight through.
            if args.gc_sections || args.common.icf != IcfArg::None {
                // The merge-fragment scan+dedup is gc-invariant AND
                // resolution-independent, so it also fits this arm's
                // window; the staged gc keeps its own window for the mark.
                let ps = match merge_pipeline.as_ref() {
                    Some(pipeline) if pipeline.has_scans() => {
                        bald_layout_bin::prescan_merge_pipelined(
                            &files,
                            &pre,
                            &file_indices,
                            pipeline,
                        )?
                    }
                    _ => bald_layout_bin::prescan_merge(&files, &pre)?,
                };
                if rdbg {
                    eprintln!(
                        "main.arm2_total: {:.3} ms",
                        at.elapsed().as_secs_f64() * 1e3
                    );
                }
                Ok(Some(bald_layout_bin::PreLayout::Pre(pre, Some(ps))))
            } else {
                Ok(Some(bald_layout_bin::PreLayout::Core(
                    bald_layout_bin::bin_core(
                        &files,
                        &discarded,
                        &opts,
                        &empty_dels,
                        Some(pre),
                        None,
                    )?,
                )))
            }
        },
    );
    let (mid, resolution_done, early_done) = arm_a?;
    let pre_core = pre_core?;
    let gc_pre = gc_pre_slot.into_inner().expect("gc precompute slot");
    if rdbg {
        eprintln!(
            "main.mid+bin_core: {:.3} ms",
            rt.elapsed().as_secs_f64() * 1e3
        );
    }
    // --print-gc-sections: what garbage collection removes is the diff
    // against the masks going in, since those already carry the COMDAT
    // losers, which gc did not remove and ld does not report. Snapshotted
    // only when the flag asked for it.
    let pre_gc_masks: Option<Vec<Option<Vec<bool>>>> =
        (args.print_gc_sections && args.gc_sections && !args.common.relocatable)
            .then(|| discarded.clone());
    let mut resolution;
    let merge_roots = if fused_gc {
        resolution = resolution_done.expect("fused arm returns a resolution");
        timer.phase("resolve");
        let early = early_done.expect("fused arm returns the mark state");
        bald_gc::gc_finish(
            early,
            bald_gc::GcInputs {
                files: &files,
                resolution: &resolution,
                discarded: &mut discarded,
                entry: &args.common.entry,
                undefined: &undefined,
                keep_exported: args.common.shared || args.gc_keep_exported,
                script: args.script_sections.as_deref(),
            },
        )
    } else {
        resolution = resolve_finish(mid.expect("non-fused arm returns mid"))?;
        timer.phase("resolve");
        if args.gc_sections && !args.common.relocatable {
            bald_gc::gc_sections(
                bald_gc::GcInputs {
                    files: &files,
                    resolution: &resolution,
                    discarded: &mut discarded,
                    entry: &args.common.entry,
                    undefined: &undefined,
                    keep_exported: args.common.shared || args.gc_keep_exported,
                    script: args.script_sections.as_deref(),
                },
                gc_pre.as_ref(),
            )?
        } else {
            None
        }
    };
    if let Some(before) = pre_gc_masks {
        for (fi, obj) in files.iter().enumerate() {
            // A file with no COMDAT groups has no mask at all going in; gc
            // gives it one, and everything in it is gc's doing.
            let Some(now) = &discarded[fi] else { continue };
            let was = before[fi].as_deref().unwrap_or(&[]);
            for (shndx, shdr) in obj.sections.iter().enumerate() {
                if now.get(shndx) == Some(&true) && was.get(shndx) != Some(&true) {
                    println!(
                        "bald: removing unused section '{}' in file '{}'",
                        String::from_utf8_lossy(obj.section_name(shdr)),
                        obj.name
                    );
                }
            }
        }
    }
    // --no-define-common / INHIBIT_COMMON_ALLOCATION: a common symbol stops
    // being storage this library provides and becomes one it imports. The
    // shape already exists — it is what an undefined symbol in a shared
    // library is — so the whole option is this rewrite: .dynsym gets a UND
    // entry and every reference gets a dynamic relocation, which is exactly
    // what ld's output for the same link contains.
    if args.no_define_common {
        for global in &mut resolution.globals {
            if matches!(global.def, resolve::Definition::Common { .. }) {
                global.def = resolve::Definition::Dynamic {
                    dso: resolve::NO_DSO,
                    sym_type: bald_elf::STT_OBJECT,
                    size: 0,
                    weak: false,
                };
            }
        }
    }
    // --why-live: read the surviving graph backwards and say what kept each
    // matching symbol. After the sweep, so the answer is about the sections
    // that are actually in the output.
    if !args.why_live.is_empty() {
        if !args.gc_sections {
            bald_args_diagnostics::warn(format_args!(
                "--why-live: nothing was collected, so everything is live (--gc-sections)"
            ));
        }
        for chain in bald_gc::why_live(
            &files,
            &resolution,
            &discarded,
            &args.common.entry,
            &args.why_live,
        )? {
            let place = |&(f, s): &(u32, u32)| {
                let obj = &files[f as usize];
                format!(
                    "{}:({})",
                    obj.name,
                    String::from_utf8_lossy(obj.section_name(&obj.sections[s as usize]))
                )
            };
            let mut steps = chain.steps.iter();
            let first = steps.next().expect("a chain starts with its symbol");
            println!(
                "bald: live symbol: {} in {}",
                String::from_utf8_lossy(&chain.symbol),
                place(first)
            );
            for step in steps {
                println!(">>> referenced by {}", place(step));
            }
            println!(">>> which is {}", chain.root_reason);
        }
    }
    timer.phase("gc");
    if let Some(path) = &args.print_symbol_counts {
        timer.exclude(|| write_symbol_counts(path, &files, &dsos, &resolution, &archive_counts))?;
    }
    // --icf: fold identical executable sections. Runs on the post-gc masks
    // (dead sections can't be representatives) and marks every folded
    // section discarded — binning, the relocation scan, and eh_frame then
    // treat it exactly like a dropped COMDAT loser; layout redirects its
    // placement to the representative afterwards. x86-64 only for now
    // (relax/thunk re-layouts on other arches re-bin without fold state).
    let mut icf_folds: Vec<((u32, u32), (u32, u32))> = Vec::new();
    if args.common.icf != IcfArg::None
        && matches!(arch, bald_elf::Arch::X86_64 | bald_elf::Arch::Aarch64)
        && !args.common.relocatable
    {
        let mode = match args.common.icf {
            IcfArg::Safe => bald_icf::IcfMode::Safe,
            IcfArg::All => bald_icf::IcfMode::All,
            IcfArg::None => unreachable!(),
        };
        // --keep-unique: the sections defining those symbols keep their own
        // addresses, whatever they are identical to.
        let keep_unique: rustc_hash::FxHashSet<(u32, u32)> = args
            .keep_unique
            .iter()
            .filter_map(|name| {
                let g = resolution.lookup(name.as_bytes())?;
                let resolve::Definition::Section(r) = g.def else {
                    return None;
                };
                Some((
                    r.file,
                    files[r.file as usize].sym_real_shndx(r.sym as usize)?,
                ))
            })
            .collect();
        icf_folds = bald_icf::compute(&files, &discarded, &resolution, mode, arch, &keep_unique);
        // --print-icf-sections: what folded into what, in lld's shape — the
        // representative, then each section that went away into it.
        if args.print_icf_sections {
            let mut by_rep: rustc_hash::FxHashMap<(u32, u32), Vec<(u32, u32)>> =
                rustc_hash::FxHashMap::default();
            for &(gone, rep) in &icf_folds {
                by_rep.entry(rep).or_default().push(gone);
            }
            let describe = |(f, s): (u32, u32)| {
                let obj = &files[f as usize];
                format!(
                    "{}:({})",
                    obj.name,
                    String::from_utf8_lossy(obj.section_name(&obj.sections[s as usize]))
                )
            };
            let mut reps: Vec<_> = by_rep.into_iter().collect();
            reps.sort();
            for (rep, mut gone) in reps {
                println!("bald: selected section {}", describe(rep));
                gone.sort();
                for g in gone {
                    println!("bald:   removing identical section {}", describe(g));
                }
            }
        }
        for &((f, s), _) in &icf_folds {
            discarded[f as usize]
                .get_or_insert_with(|| vec![false; files[f as usize].sections.len()])[s as usize] =
                true;
        }
        if rdbg || std::env::var_os("BALD_ICF_STATS").is_some() {
            eprintln!("main.icf: {} sections folded", icf_folds.len());
            if std::env::var_os("BALD_ICF_STATS").is_some() {
                for &((f, s), (rf, rs)) in &icf_folds {
                    eprintln!(
                        "  fold {}:{} -> {}:{}",
                        files[f as usize].name,
                        String::from_utf8_lossy(
                            files[f as usize].section_name(&files[f as usize].sections[s as usize])
                        ),
                        files[rf as usize].name,
                        String::from_utf8_lossy(
                            files[rf as usize]
                                .section_name(&files[rf as usize].sections[rs as usize])
                        ),
                    );
                }
            }
        }
    }

    // -r/--relocatable: merge into one ET_REL object — bin sections
    // verbatim, keep the relocations, and stop before any address is
    // assigned.
    if args.common.relocatable {
        if !dsos.is_empty() {
            anyhow::bail!("shared libraries cannot appear in a relocatable (-r) link");
        }
        if args.common.shared || args.pie {
            anyhow::bail!("-r cannot be combined with -shared or -pie");
        }
        // -r keeps relocations, so nothing is relaxed.
        let bin = bald_layout_bin::bin_sections(
            &files,
            &resolution,
            &discarded,
            &opts,
            &Default::default(),
            None,
            None,
        )?;
        timer.phase("layout");
        bald_output_rel::write(
            &args.common.output,
            &files,
            &resolution,
            &bin,
            arch,
            e_flags,
        )?;
        timer.phase("write");
        if args.gdb_index || args.separate_debug_file.is_some() {
            post_process_debug(args)?;
            timer.phase("debug-split");
        }
        if let Some(plugin) = &mut lto {
            if !args.save_temps {
                plugin.cleanup();
            }
            timer.phase("lto-cleanup");
        }
        if let Some(record) = &route_record {
            record.write(&args.common.output, timer.samples());
        }
        return Ok(());
    }
    // Moderate debug-heavy links are too small for the speculative reserved
    // mapping started before input expansion, but still pay thousands of
    // serialized write faults. At this point GC has finalized the live input
    // set and the remaining layout is long enough to hide a sparse mapping's
    // fault work. Count only section types that can contribute bytes to the
    // output; relocation/symbol/string metadata is consumed, not copied.
    let price_sparse =
        configured_sparse.is_none() && layout_prepopulate.is_none() && automatic_sparse_candidate;
    let live_file_bytes: u64 = if price_sparse {
        early_live_file_bytes.unwrap_or_else(|| live_file_section_bytes(&files, &discarded))
    } else {
        0
    };
    let sparse_mib = match configured_sparse {
        Some(0) => None,
        Some(mib) => Some(mib),
        None if price_sparse => {
            late_sparse_prepopulate_mib(files.len(), total_file_bytes, live_file_bytes)
        }
        None => None,
    };
    if std::env::var_os("BALD_WRITE_STATS").is_some() {
        eprintln!(
            "layout.sparse-prepopulate: files={} input_bytes={} live_bytes={} mib={:?} early_mib={:?}",
            files.len(),
            total_file_bytes,
            live_file_bytes,
            sparse_mib,
            early_sparse_mib
        );
    }
    if layout_prepopulate.is_none()
        && let Some(mib) = sparse_mib
    {
        layout_prepopulate = early_sparse_prepopulate.take();
        if layout_prepopulate.is_none() {
            layout_prepopulate = output::LayoutPrepopulate::start_sparse(
                &args.common.output,
                mib << 20,
                sparse_workers,
            )?;
        }
    }
    drop(early_sparse_prepopulate);
    let mut layout = layout::compute(
        layout::LayoutInputs {
            files: &files,
            dsos: &dsos,
            discarded: &discarded,
            options: &opts,
            merge_roots: merge_roots.as_deref(),
            folds: &icf_folds,
        },
        &mut resolution,
        pre_core,
    )?;
    timer.phase("layout");

    let debug_blobs = bald_elf_diagnostics::check_and_compress(
        args,
        &files,
        &dsos,
        &resolution,
        &mut layout,
        &opts,
    )?;
    timer.phase("compress-debug");

    // Phase 4: parallel copy + relocate into the output mmap.
    report_mem("pre-write");
    let streaming_write = output::streaming_write_route(&layout, layout_prepopulate.is_some());
    let write_workers =
        streaming_write.then_some(if layout.file_data_end >= output::GIANT_WRITE_MIN_BYTES {
            32
        } else {
            16
        });
    let write = || {
        output::write(output::WriteRequest {
            path: &args.common.output,
            files: &files,
            resolution: &resolution,
            layout: &layout,
            strip_all: args.common.strip_all,
            dynamic_linker: &args.dynamic_linker,
            debug_blobs: &debug_blobs,
            prepared_output: layout_prepopulate,
        })
    };
    if let Some(workers) = write_workers {
        let pool = build_primed_route_pool(workers)?;
        pool.install(write)?;
        std::mem::forget(pool);
    } else {
        write()?;
    }
    // --oformat binary: the ELF that was just written is the source of the
    // image, not the deliverable.
    if args.oformat_binary {
        output::write_binary_image(&args.common.output, &layout)?;
    }
    report_mem("post-write");
    timer.phase("write");
    if args.gdb_index || args.separate_debug_file.is_some() {
        post_process_debug(args)?;
        timer.phase("debug-split");
    }

    // Let the plugin delete its temporary object files now the output exists.
    if let Some(plugin) = &mut lto {
        plugin.cleanup();
        timer.phase("lto-cleanup");
    }
    if let Some(record) = &route_record {
        record.write(&args.common.output, timer.samples());
    }

    // The link is done: everything below only needs to reach the caller (or
    // the fork parent's notify). Dropping the per-link structures walks
    // thousands of per-file heap objects — measurably on the critical path,
    // since it happens before the parent is signalled. Leak them instead;
    // process exit reclaims faster than any destructor.
    std::mem::forget((files, dsos, resolution, discarded, layout));

    Ok(())
}
