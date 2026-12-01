use anyhow::Result;
use bald_input_cache_io::output_digest::OutputDigests;
use bald_wasm_features::features;
use bald_wasm_options::Options;
use bald_wasm_output::output::Linked;
use bald_wasm_partial::partial;
use bald_wasm_reports::{files as report_files, reports};
use bald_wasm_resolution::link::signature_mismatch;
use bald_wasm_select::select::{make_signature_stub, normalize_import_signatures, recover_signature_mismatches};
use bald_wasm_wrap::wrap;
use hashbrown::HashSet;

// Input bytes and generated spellings are retained for the entire link.
// The selection table and symbol records share those immutable names.

/// Link, and hand the image to `publish`; or leave the output alone when the
/// relink cache proves it current.
pub fn link(
    opts: &Options,
    diagnostics: &bald_args_diagnostics::Diagnostics,
    argv: &[&str],
    done: Option<i32>,
    publish: impl FnOnce(Linked, Option<&OutputDigests>) -> Result<()>,
) -> Result<()> {
    report_files::check_dependency_destination(opts)?;
    let storage = bald_input_storage::LinkStorage::new();
    // Reuse the workers' compact first block on the calling thread too. Tiny
    // input probes need only ordinary pages; larger links retain arena refill.
    if let Some(seed) = bald_input_storage::CompactArenaSeed::reserve(storage.clone(), 1) {
        seed.install_worker(0);
    }
    let cache_paths = bald_cache_path_policy::CachePaths::explicit(&bald_env::cache(opts.cache.as_deref(), false));
    if let Some(paths) = &cache_paths {
        paths.check_declared(&opts.output)?;
        for path in [
            opts.map.as_ref(),
            opts.why_extract.as_ref(),
            opts.time_trace.as_ref(),
            opts.reproduce.as_ref(),
            opts.dependency_file.as_ref(),
            opts.lto_object.as_ref(),
            opts.lto_library.as_ref(),
            opts.lto_backend.as_ref(),
        ]
        .into_iter()
        .flatten()
        {
            paths.check_declared(path)?;
        }
        for path in &opts.aux_files {
            paths.check_declared(path)?;
        }
    }
    let session = crate::relink::open(&storage, opts, argv);
    let cache = bald_input_cache_state::CacheHandles::new(session.as_ref());
    report_files::check_dependency_cache(opts, cache.commit().cache_path())?;
    // Inputs are opened one at a time, as a narrow pool would: map all but
    // the smallest rather than copying each in turn.
    let record_dependencies = opts.reproduce.is_some() || opts.dependency_file.is_some();
    let context =
        bald_input_load::InputContext::new(&storage, cache.recorder(), record_dependencies, opts.verbose, None)
            .with_read_cutoff(None, Some(1))
            .with_cache_paths(cache_paths);
    let mut timer = bald_timing::Timer::new(
        opts.time || opts.stats,
        opts.time_trace.is_some(),
        std::time::Instant::now(),
        None,
        None,
    );
    // The fast paths prove and patch on a few workers: a thread per
    // core on a large host costs a null relink most of its time.
    let fast = |timer: &mut bald_timing::Timer| crate::relink::try_fast(opts, argv, &context, cache.commit(), timer);
    let few = bald_execution::build(rayon::ThreadPoolBuilder::new().num_threads(8)).ok();
    let relinked = match few {
        Some(pool) => pool.install(|| fast(&mut timer)),
        None => fast(&mut timer),
    };
    if relinked {
        if opts.dependency_file.is_some() {
            context.record_cached_dependencies();
            report_files::write_dependencies(opts, &report_files::dependencies(opts, &context), || Ok(()))?;
        }
        // Released and kept from this thread, as a full link's output is.
        crate::relink::release_then_retain(opts, argv, cache.commit(), done);
        bald_wasm_replace_relink::settle();
        return Ok(());
    }
    let mut planned_opts = opts.clone();
    // An incremental link naming no ThinLTO cache keeps one beside its relink cache.
    let adapter = &planned_opts.lto_adapter;
    let wants =
        opts.incremental && opts.lto_cache.is_none() && !(adapter.index_only || adapter.emit_llvm || adapter.emit_asm);
    if let Some(chosen) = bald_lto_cache_dir::beside(wants, cache.commit().cache_path()) {
        planned_opts.lto_cache = Some(chosen);
        planned_opts.lto_adapter.cache_policy.get_or_insert_with(|| bald_lto_cache_dir::POLICY.to_owned());
    }
    // Every retained transform and planner proves its current inputs. Reports,
    // LTO and an externally replaced image must still run, but none invalidates
    // these independent derived results.
    planned_opts.replan = bald_relink_reuse::ReuseStore::Wasm.open_proven(cache.commit().read());
    planned_opts.archive_order_reuse =
        bald_relink_reuse::ReuseStore::WasmArchiveOrder.open_proven(cache.commit().read());
    let opts = &planned_opts;
    bald_relink_artifact::forget(&context);
    let mut files = Vec::new();
    let mut dependencies = Vec::new();
    let result = crate::relink::note_side_inputs(&context, opts)
        .and_then(|()| link_impl(opts, diagnostics, &storage, &context, &mut timer, &mut files))
        .and_then(|mut linked| {
            // Room for a re-placing patch (`bald_wasm_room`), recorded with
            // the snapshot this output's layout is read into. A map was
            // written of the image without it.
            let roomy = opts.reserves_room();
            if let Some(reserved) = (roomy && linked.staged.is_none()).then(|| bald_wasm_room::reserve(&linked.bytes)) {
                linked.bytes = reserved.unwrap_or(linked.bytes);
            }
            let placed = linked.placed.take().map(|placed| (placed, linked.data_end));
            let digests = bald_input_cache_state::output_digests(cache.commit().read());
            dependencies = report_files::dependencies(opts, &context);
            report_files::write_dependencies(opts, &dependencies, || publish(linked, digests)).map(|()| placed)
        });
    let result = result.map(|placed| {
        timer.phase("wasm-write");
        // What was reused is known; report it while the build still listens.
        if opts.stats
            && let Some(reuse) = &opts.replan
        {
            reuse.report_with(opts.archive_order_reuse.as_deref());
        }
        // The output's identity is final before the build is released; the
        // kept copy follows in teardown.
        bald_input_cache_store::settle_output_before_release(cache.commit(), done.is_some());
        // The output is complete: release the waiting parent.
        if let Some(fd) = done {
            let _ = bald_subprocess::notify_parent(fd);
        }
        crate::relink::retain(opts, argv, cache.commit());
        timer.phase("wasm-retain");
        let map_manifest = opts.map.as_ref().and_then(|_| bald_relink_artifact::input_manifest(cache.commit().read()));
        crate::relink::finish(&context, cache.commit(), diagnostics.warnings() > 0, opts, argv, dependencies);
        timer.phase("wasm-cache");
        crate::relink::record(opts, cache.commit(), &files, placed);
        if let Some(((cache, map), manifest)) = cache.commit().cache_path().zip(opts.map.as_ref()).zip(map_manifest) {
            bald_relink_artifact::save(cache, &opts.output, map, manifest);
        }
        timer.phase("wasm-snapshot");
        if let Some(reuse) = &opts.archive_order_reuse {
            reuse.save();
        }
        if let Some(reuse) = &opts.replan {
            reuse.save();
        }
    });
    timer.phase("wasm-finish");
    if let Some(path) = &opts.time_trace {
        let default_path = opts.output.with_extension("time-trace.json");
        let path = if path.as_os_str().is_empty() { &default_path } else { path };
        let transaction = bald_output_io::OutputTransaction::default();
        bald_timing::write_time_trace(path, 0, timer.samples(), &transaction)?;
        transaction.commit()?;
    }
    report_files::reproduce(opts, diagnostics, &context)?;
    result
}

fn link_impl<'a>(
    opts: &Options,
    diagnostics: &bald_args_diagnostics::Diagnostics,
    storage: &'a bald_input_storage::LinkStorage,
    context: &bald_input_load::InputContext<'a>,
    timer: &mut bald_timing::Timer,
    files: &mut Vec<bald_wasm_incr_snapshot::record::InputFile<'a>>,
) -> Result<Linked> {
    let bald_wasm_load::load::Loaded {
        archive_pool,
        environment,
        input_names,
        lazy,
        lazy_positions,
        bitcode_positions,
        libraries,
        library_positions,
        lto,
        objects,
        shared_definitions,
        stubs,
        files: input_files,
        skipped_members,
    } = bald_wasm_load::load::run(bald_wasm_load::load::LoadedInputs { context, opts, storage })?;
    for member in skipped_members {
        diagnostics.warn(format_args!("archive member '{member}' is neither Wasm object file nor LLVM bitcode"));
    }
    *files = input_files;
    let Some(bald_wasm_archive_resolve::archive_resolve::Resolved {
        lazy_data,
        stubs,
        mut active,
        archive_pool,
        mut defs,
        duplicate_warnings,
        extraction_rows,
        lazy,
        mut objects,
        mut roots,
        shared_definitions,
        variants,
        wrapped,
        lto_rounds: _,
        lto_toolchain,
    }) = bald_wasm_archive_resolve::archive_resolve::run(bald_wasm_archive_resolve::archive_resolve::ResolvedInputs {
        archive_pool,
        diagnostics,
        environment,
        input_names,
        lazy,
        lazy_positions,
        bitcode_positions,
        library_positions,
        lto,
        objects,
        opts,
        shared_definitions,
        storage,
        stubs,
        timer,
    })?
    else {
        return Ok(Linked::new(Vec::new()));
    };
    if let Some(toolchain) = lto_toolchain {
        crate::relink::note_toolchain(context, opts, &toolchain);
    }
    let mut effective_opts;
    let opts = if opts.wrap.is_empty() {
        opts
    } else {
        effective_opts = opts.clone();
        effective_opts.wrap.retain(|name| wrapped.contains(name));
        &effective_opts
    };
    reports::extracted(opts, &extraction_rows)?;
    timer.phase("wasm-resolution");
    // Archive closure is complete; release metadata for unused bitcode members.
    drop(lazy);
    let mut definition_stubs = HashSet::new();
    let mut suppressed_exports = HashSet::new();
    for warning in duplicate_warnings {
        diagnostics.warn(format_args!("{warning}"));
    }
    for (name, resolution) in variants {
        // wasm-ld does not transfer an export_name from a signature variant.
        for object in &mut objects {
            let indices: Vec<_> = object
                .symbols
                .iter_mut()
                .filter(|s| s.kind == 0 && s.name == name)
                .map(|symbol| {
                    symbol.flags &= !0x20;
                    symbol.index
                })
                .collect();
            object.exports.retain(|(_, index)| !indices.contains(index));
        }
        if resolution.primary_loses {
            suppressed_exports.insert(name.clone());
        }
        for (variant, refs) in resolution.stubs {
            let message = signature_mismatch(&objects, &name, variant, resolution.selected)?;
            diagnostics.warn(format_args!("{message}"));
            for r in refs {
                make_signature_stub(&mut objects, r, storage)?;
                definition_stubs.insert(r);
            }
        }
    }
    roots.retain(|name| !suppressed_exports.contains(name));
    let features = features::collect(opts, &objects, &active)?;
    // LLD checks the original declarations before wrapping redirects them.
    // A redirected reference then takes the wrapper's import attributes.
    if !opts.wrap.is_empty()
        && objects.iter().zip(&active).any(|(object, &active)| {
            active && object.import_constraints.iter().any(|&si| opts.wrap.contains(object.symbols[si].name))
        })
    {
        bald_wasm_import_names::import_names(&objects, &active, &defs)?;
    }
    wrap::apply(opts, &mut objects, &mut active, &mut defs, storage)?;
    normalize_import_signatures(&mut objects, &active, &defs)?;
    if opts.relocatable() {
        recover_signature_mismatches(&mut objects, &active, &defs, diagnostics, storage, None, None)?;
        // As in wasm-ld, a partial link holds --export to the same
        // unresolved-symbol policy as a final link.
        for name in roots.iter().filter(|name| opts.exports.contains(name)) {
            let defined = defs.get(name).is_some_and(|&(o, s)| !objects[o].symbols[s].undefined());
            if defined || !opts.reports_unresolved() {
                continue;
            }
            let message = format!("symbol exported via --export not found: {name}");
            anyhow::ensure!(opts.warn_unresolved, "{message}");
            diagnostics.warn(format_args!("{message}"));
        }
        timer.phase("wasm-partial-prepare");
        let result = partial::link(opts, &objects, &active, &defs, &roots);
        timer.phase("wasm-partial-link");
        return result;
    }
    let bald_wasm_gc_types::Live {
        selection:
            bald_wasm_gc_types::SelectionState {
                linker_names,
                active,
                address_limit,
                archive_pool,
                defs,
                dtors,
                exports,
                libraries,
                memory64,
                objects,
                pointer_type,
                resolution_cache,
                runtime_exports,
                section_bounds,
                signature_stubs,
                synthetic_object,
                table64,
                want_ctors,
            },
        constructors,
        live_code,
        live_data,
        live_globals,
        live_symbols,
        live_tags,
        tls_type,
        get_tls_base_type,
        type_maps,
        types,
        void_type,
    } = bald_wasm_gc_walk::walk(bald_wasm_gc_roots::prepare(bald_wasm_gc_types::LiveInputs {
        active,
        archive_pool,
        definition_stubs,
        defs,
        diagnostics,
        libraries,
        objects,
        opts,
        roots,
        storage,
        suppressed_exports,
        timer,
    })?)?;
    reports::garbage_collection(opts, &objects, &active, &live_code, &live_data, &live_globals, &live_tags);
    let bald_wasm_imports::imports::Imports {
        active,
        collected_tls,
        defs,
        dynamic_got,
        exports,
        global_imports,
        imports,
        init_tls,
        libraries,
        live_code,
        live_data,
        memory64,
        objects,
        pointer_type,
        resolution_cache,
        symbols,
        synthetic_global_ids,
        synthetic_globals,
        table64,
        tag_imports,
        type_maps,
        values,
        want_ctors,
        weak_functions,
    } = bald_wasm_imports::imports::run(bald_wasm_imports::imports::ImportsInputs {
        lazy_data,
        active,
        defs,
        diagnostics,
        exports,
        libraries,
        live_code,
        live_data,
        live_globals: &live_globals,
        live_symbols,
        memory64,
        objects,
        opts,
        pointer_type,
        resolution_cache,
        shared_definitions,
        table64,
        timer,
        tls_type,
        get_tls_base_type,
        type_maps,
        want_ctors,
        stubs,
        linker_names,
    })?;
    reports::synthetic_garbage_collection(
        opts,
        &objects,
        &active,
        want_ctors || !constructors.is_empty(),
        &(weak_functions.iter()).map(|stub| objects[stub.symbol.0].symbols[stub.symbol.1].name).collect(),
        |name| bald_wasm_imports::imports::defines(&synthetic_global_ids, name) || defs.contains_key(name),
        &collected_tls,
    );
    let bald_wasm_memory_types::Memory {
        memory:
            bald_wasm_memory_types::MemoryState {
                active,
                address_limit,
                archive_pool,
                commons,
                data,
                data_addrs,
                data_end,
                defs,
                element_ids,
                function_ids,
                functions,
                global_imports,
                imports,
                init_flag,
                initial,
                live_globals,
                live_tags,
                maximum,
                memory64,
                passive_data,
                passive_elements,
                passive_ids,
                resolution_cache,
                retained_dwarf,
                stack_top,
                strings,
                symbols,
                synthetic_globals,
                synthetic_object,
                tag_imports,
                tls_alignment,
                tls_base,
                tls_size,
                values,
                weak_functions,
            },
        ctors_id,
        tls_id,
        weak_start,
    } = bald_wasm_memory_values::assign(bald_wasm_memory_layout::layout(bald_wasm_memory_types::MemoryInputs {
        active,
        address_limit,
        archive_pool,
        defs,
        global_imports,
        imports,
        init_tls,
        live_code,
        live_data,
        live_globals,
        live_tags,
        memory64,
        objects: &objects,
        opts,
        resolution_cache,
        section_bounds,
        symbols,
        synthetic_globals,
        synthetic_object,
        tag_imports,
        values,
        weak_functions,
    })?)?;
    bald_wasm_image::image::image(bald_wasm_image_layout::layout::Image {
        active,
        address_limit,
        archive_pool,
        commons,
        constructors,
        ctors_id,
        data,
        data_addrs,
        data_end,
        defs,
        dtors,
        dynamic_got,
        element_ids,
        exports,
        features,
        function_ids,
        functions,
        global_imports,
        imports,
        init_flag,
        initial,
        libraries,
        live_globals,
        live_tags,
        maximum,
        memory64,
        objects: &objects,
        opts,
        passive_data,
        passive_elements,
        passive_ids,
        pointer_type,
        resolution_cache,
        retained_dwarf,
        runtime_exports,
        signature_stubs,
        stack_top,
        strings,
        symbols,
        synthetic_global_ids,
        synthetic_globals,
        synthetic_object,
        table64,
        tag_imports,
        timer,
        tls_alignment,
        tls_base,
        tls_id,
        tls_size,
        tls_type,
        type_maps,
        types,
        values,
        void_type,
        want_ctors,
        weak_functions,
        weak_start,
    })
}
