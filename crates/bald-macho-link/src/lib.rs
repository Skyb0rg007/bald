mod reexports;
mod tls;

use anyhow::{Context, Result};
use bald_process_lifetime::ProcessLifetime;
use rustc_hash::FxHashSet;
use std::path::Path;

use bald_macho_discover::{Discovery, DiscoveryInputs, discover};
use bald_macho_dylib::MachoDylib;
use bald_macho_exports::{WeakDefinitionInputs, interposable_definitions, weak_definitions};
use bald_macho_finish::{
    FinishConfig, FinishContext, FinishDynamic, FinishFixups, FinishImage, FinishInput, FinishLink, FinishPolicies,
    finish,
};
use bald_macho_finish_emit::{EmitCommandOptions, EmitOptions, EmitSymbolOptions};
use bald_macho_input::MachoObject;
use bald_macho_layout::{ImageLayout, LayoutOptions, LayoutRequest, layout_reusing as layout_image};
use bald_macho_patch_snapshot::record::{IncrementalSource, PatchSource};
use bald_macho_prepare::{PrepareOptions, Prepared, prepare};

use bald_macho_core::{Arch, MachoOpts};

use bald_macho_link_image::addresses::{AddressImage, AddressImports, AddressOptions, AddressRequest, AddressSymbols};
use bald_macho_link_image::image::{BuiltImage, ImageLink, ImageOptions, ImageRequest, ImageSynthetics};
use bald_macho_link_synthetics::SyntheticRequest;

pub struct LinkedImage<'link> {
    /// Complete except for the UUID and code signature: see `signature`.
    /// The file up to its link-edit data, then the rest.
    pub image: Vec<u8>,
    /// See `EmitOutput::holes`.
    pub holes: Vec<std::ops::Range<u64>>,
    pub linkedit: Vec<u8>,
    /// Where `linkedit` starts in the file; see `EmitOutput::linkedit`.
    pub linkedit_start: usize,
    /// What was already written to `MachoOpts::early_output`.
    pub early: Option<bald_macho_finish_emit::EarlyWrite>,
    pub map: Option<String>,
    pub unused_dylibs: Vec<String>,
    pub alias_warnings: Vec<String>,
    pub signature: bald_macho_finish_emit::PendingSignature,
    pub patch: Option<PatchSource<'link>>,
}

pub fn link<'link>(
    output: &Path,
    opts: &MachoOpts,
    objects: Vec<MachoObject<'link>>,
    dylibs: Vec<MachoDylib>,
    dylib_uses: &[bald_macho_core::DylibUse],
    phase: &mut dyn FnMut(&str),
) -> Result<LinkedImage<'link>> {
    // Treat object aliases like -alias throughout resolution, GC, exports,
    // and emission. Objects without N_INDR need no extra symbol traversal.
    // Command-line aliases enter the symbol table before object definitions.
    let mut aliases = opts.aliases.to_vec();
    let mut alias_positions = vec![0; aliases.len()];
    let mut hidden_aliases = Vec::new();
    let mut hidden_sources = Vec::new();
    let mut explicit_alias_roots = Vec::new();
    for (position, object) in objects.iter().enumerate().filter(|(_, object)| object.has_indirect_symbols) {
        for symbol in object
            .symbols
            .iter()
            .filter(|symbol| !symbol.is_stab() && symbol.is_ext() && symbol.n_type_field() == bald_macho_types::N_INDR)
        {
            let target = std::str::from_utf8(object.indirect_target(symbol))
                .context("non-UTF-8 indirect alias target is unsupported")?;
            let name =
                std::str::from_utf8(object.sym_name(symbol)).context("non-UTF-8 indirect alias name is unsupported")?;
            if symbol.is_private_ext() {
                hidden_sources.push((target.to_owned(), name.to_owned()));
            }
            aliases.push((target.to_owned(), name.to_owned()));
            alias_positions.push(position + 1);
        }
    }
    let input_aliases = aliases.len() != opts.aliases.len();
    let mut effective;
    let opts = if aliases.is_empty() {
        opts
    } else {
        let mut definitions: rustc_hash::FxHashMap<&[u8], (bool, usize)> = Default::default();
        for (position, object) in objects.iter().enumerate() {
            for symbol in &object.symbols {
                if !symbol.is_stab() && symbol.is_ext() && (symbol.is_defined_sect() || symbol.is_absolute()) {
                    let weak = symbol.is_weak_def();
                    let entry = definitions.entry(object.sym_name(symbol)).or_insert((weak, position + 1));
                    if entry.0 && !weak {
                        *entry = (weak, position + 1);
                    }
                }
            }
        }
        let selected = bald_macho_aliases::strength::select(
            &aliases,
            &alias_positions,
            |name| definitions.get(name.as_bytes()).copied(),
            opts.demangle,
        )?;
        explicit_alias_roots.extend(
            selected.iter().filter(|&&index| alias_positions[index] == 0).map(|&index| aliases[index].1.clone()),
        );
        aliases = selected.into_iter().map(|index| aliases[index].clone()).collect();
        hidden_aliases
            .extend(hidden_sources.into_iter().filter(|pair| aliases.contains(pair)).map(|(_, name)| name.into()));
        effective = opts.clone();
        effective.aliases = &aliases;
        if !hidden_aliases.is_empty() {
            hidden_aliases.extend_from_slice(opts.unexported_symbols.unwrap_or_default());
            effective.unexported_symbols = Some(&hidden_aliases);
        }
        // The patch format records command-line aliases, not N_INDR inputs.
        effective.record_patch &= !input_aliases;
        &effective
    };
    let Prepared {
        alias_warnings,
        init_offsets,
        arch,
        page,
        stub_size,
        mode,
        mut dylib_uses,
        previous_dylibs,
        mut names,
        mut object_names,
        mut import_ordinal,
        flat_ok,
        mut objects,
        mut dylibs,
        mut folds,
        live,
        mut out_secs,
        mut placements,
        mut globals,
        mut section_boundaries,
        commons,
        alias_common_targets,
        import_aliases,
        mut weak_imports,
        resolved_imports,
        hidden_weak,
    } = prepare(
        PrepareOptions {
            previous_dylibs: opts.previous_dylibs,
            lto_references: opts.lto_references,
            lto_strong_references: opts.lto_strong_references,
            sectcreate: opts.sectcreate,
            kind: opts.kind,
            entry: opts.entry,
            demangle: opts.demangle,
            order_file: opts.order_file,
            icf: opts.icf,
            flat_namespace: opts.flat_namespace,
            dead_strip: opts.dead_strip,
            dead_strip_dylibs: opts.dead_strip_dylibs,
            undefined_dynamic: opts.undefined_dynamic,
            dynamic_lookup: opts.dynamic_lookup,
            loader_exports: opts.loader_exports,
            why_live: opts.why_live,
            header: &opts.header,
            init_offsets: opts.header.init_offsets || opts.chained_fixups,
            undefined: opts.undefined,
            exported: opts.exported_symbols,
            unexported: opts.unexported_symbols,
            static_executable: opts.static_executable,
            aliases: opts.aliases,
            explicit_alias_roots: &explicit_alias_roots,
            init: opts.init,
            max_default_common_align: opts.max_default_common_align,
        },
        objects,
        dylibs,
        dylib_uses,
        phase,
    )?;
    let kept_aliases: Vec<_> = opts
        .aliases
        .iter()
        .filter(|(_, alias)| {
            live.as_ref().is_none_or(|live| {
                names.find(alias.as_bytes()).is_none_or(|name| live.name_is_referenced(name.index()))
            })
        })
        .cloned()
        .collect();
    let mut stripped_opts = opts.clone();
    stripped_opts.aliases = &kept_aliases;
    let opts = &stripped_opts;
    // As ld64, which names the first in its own order.
    if opts.no_weak_imports
        && let Some(name) =
            (weak_imports.iter()).filter(|name| import_ordinal.contains_key(name)).map(|&name| &names[name]).min()
    {
        let name = bald_macho_names::diagnostic_symbol(name, opts.demangle);
        anyhow::bail!("weak import of symbol '{name}' not supported because of option: -no_weak_imports");
    }
    let dylib = mode.is_dylib_like();
    let base = opts.header.base(mode);
    let dylib_weak_exports: FxHashSet<&[u8]> = (dylibs.iter())
        .flat_map(|dylib| dylib.weak_exports.iter().map(Vec::as_slice))
        .chain(opts.loader_weak_exports.iter().map(Vec::as_slice))
        .collect();
    let has_weak_dylib_exports = !dylib_weak_exports.is_empty();
    let weak_inputs = WeakDefinitionInputs {
        objects: &objects,
        globals: &globals,
        hidden_weak: &hidden_weak,
        object_names: &object_names,
        names: &names,
        aliases: opts.aliases,
        exported: opts.exported_symbols,
        unexported: opts.unexported_symbols,
        dylib_weak_exports: &dylib_weak_exports,
        mode,
    };
    let mut weak_defs = weak_definitions(&weak_inputs);
    // A flat-namespace dylib reaches its own exports as the weak ones,
    // through stubs and bound slots, but bound by flat lookup.
    let interposable = if opts.flat_namespace { interposable_definitions(&weak_inputs) } else { FxHashSet::default() };
    weak_defs.extend(interposable.iter().copied());
    let Discovery {
        mut stub_names,
        objc_stub_names,
        objc_msg_send,
        mut got_names,
        mut import_all,
        mut local_got_names,
        mut local_got_def,
        mut local_got_owner,
        pers_names,
        pers_idx,
        cu_entry_count,
        cu_lsda_count,
        undefined_personality,
        tlvp_names,
        tlvp_local,
        tlvp_owner,
    } = discover(DiscoveryInputs {
        arch,
        has_dyld: mode.has_dyld(),
        objects: &objects,
        live: live.as_ref(),
        names: &names,
        object_names: &object_names,
        globals: &globals,
        commons: &commons,
        import_ordinal: &import_ordinal,
        flat_ok,
        weak_defs: &weak_defs,
    });
    if opts.header.objc_stubs_small
        && arch == Arch::Arm64
        && !objc_stub_names.is_empty()
        && let Some(dispatcher) = objc_msg_send.filter(|name| {
            !globals.contains_key(name)
                || weak_defs.contains(name)
                || matches!(globals.get(name), Some(bald_macho_core::Def::Absolute { .. }))
        })
        && !stub_names.contains(&dispatcher)
    {
        stub_names.push(dispatcher);
    }
    init_offsets.finish_discovery(&mut objects);
    for name in opts.undefined {
        if let Some(id) = names.find(name.as_bytes()) {
            let id = import_aliases.get(&id).copied().unwrap_or(id);
            if !globals.contains_key(&id) && !commons.contains_key(&id) && import_ordinal.contains_key(&id) {
                import_all.insert(id);
            }
        }
    }
    if mode.has_dyld() && !mode.is_dylib_like() {
        let candidates = bald_macho_core::entry_candidates(opts.entry, opts.static_executable);
        if let Some(name) = candidates.iter().find_map(|candidate| names.find(candidate.as_bytes()))
            && !globals.contains_key(&name)
            && (flat_ok || import_ordinal.contains_key(&name))
        {
            if !stub_names.contains(&name) {
                stub_names.push(name);
            }
            if !got_names.contains(&name) {
                got_names.push(name);
            }
            import_all.insert(name);
        }
    }
    tls::check(tls::Inputs {
        arch,
        objects: &objects,
        placements: &placements,
        object_names: &object_names,
        names: &names,
        globals: &globals,
        dylibs: &dylibs,
        ordinals: &import_ordinal,
        tlvp: &tlvp_names,
    })?;
    // A dropped personality would leave the LSDA without the routine that
    // runs it, so a throw skips cleanups.
    if let Some((name, object)) = undefined_personality {
        return Err(bald_error::resolution(format!(
            "{}: undefined symbol {}, referenced from compact unwind",
            objects[object.index()].name,
            bald_macho_names::diagnostic_symbol(&names[name], opts.demangle)
        )));
    }
    let reexports = reexports::plan(
        reexports::Request {
            opts,
            mode,
            objects: &objects,
            names: &names,
            globals: &globals,
            commons: &commons,
            import_ordinal: &import_ordinal,
            import_aliases: &import_aliases,
        },
        &mut import_all,
    )?;
    // Library load policy follows the references that resolution saw,
    // including dead atoms. Emitted symbol/bind tables stay live-only.
    let dylib_imports = || import_all.iter().chain(&resolved_imports);
    let unused = bald_macho_dylib_plan::unused(dylibs.len(), dylib_imports(), &import_ordinal);
    let unused_dylibs =
        (unused.iter()).filter(|_| opts.warn_unused_dylibs).map(|&index| dylibs[index].install_name.clone()).collect();
    bald_macho_dylib_plan::weaken_optional(&mut dylib_uses, dylib_imports(), &import_ordinal, &weak_imports);
    bald_macho_dylib_plan::fulfil_previous(&previous_dylibs, dylib_imports(), &import_ordinal, &names, &mut dylib_uses);
    let removed_weak = bald_macho_dylib_plan::strip(
        &unused,
        opts.dead_strip_dylibs,
        &mut dylibs,
        &mut dylib_uses,
        &mut import_ordinal,
    );
    // Preserve native overrides through a stripped public reexport. ld64.lld
    // does not announce newly generated LTO definitions through this path.
    let native_weak_overrides: FxHashSet<&[u8]> = removed_weak
        .iter()
        .filter_map(|name| names.find(name))
        .filter(|name| match globals.get(name) {
            Some(bald_macho_core::Def::Section { obj, .. }) => !objects[obj.index()].lto_generated,
            Some(bald_macho_core::Def::Absolute { .. }) => objects.iter().any(|object| {
                !object.lto_generated
                    && object.symbols.iter().any(|symbol| {
                        symbol.is_ext()
                            && symbol.is_absolute()
                            && !symbol.is_weak_def()
                            && object.sym_name(symbol) == &names[*name]
                    })
            }),
            _ => false,
        })
        .map(|name| &names[name])
        .collect();
    drop(removed_weak);
    let optional_dylibs = if opts.header.incremental {
        dylib_uses
            .iter()
            .enumerate()
            .filter(|(_, usage)| usage.optional && !usage.reexport && !usage.upward)
            .map(|(index, _)| index as u32 + 1)
            .collect()
    } else {
        Vec::new()
    };
    let imported_weak_defs =
        bald_macho_finish::imported_weak_definitions(&dylibs, &names, &import_ordinal, opts.loader_weak_exports);
    // Export-trie reexports name load commands even when ordinary imports
    // use flat lookup. Capture only these targets after dylib renumbering.
    let reexport_ordinals = (opts.flat_namespace && !reexports.is_empty()).then(|| {
        reexports
            .iter()
            .filter_map(|&(_, target)| import_ordinal.get(&target).map(|&ordinal| (target, ordinal)))
            .collect::<rustc_hash::FxHashMap<_, _>>()
    });
    if opts.flat_namespace {
        bald_macho_dylib_plan::flatten(&mut import_ordinal);
    }
    let mut synthetic = bald_macho_link_synthetics::add(SyntheticRequest {
        sectcreate: opts.sectcreate,
        out_secs: &mut out_secs,
        names: &names,
        tlvp_names: &tlvp_names,
        objc_stub_names: &objc_stub_names,
        stub_names: &stub_names,
        got_names: &got_names,
        local_got_names: &local_got_names,
        commons: &commons,
        stub_size,
        arch,
        cu_entry_count,
        got_const: opts.header.data_const != Some(false),
        header: &opts.header,
        cu_lsda_count,
        personality_count: pers_names.len(),
        no_unwind_info: opts.no_compact_unwind,
        incremental: opts.header.incremental,
    })?;
    section_boundaries.complete(&mut out_secs, &opts.header)?;
    // Remapped images cannot place new atoms by their original section names.
    // Synthetic reserves would also collide with explicit rename destinations.
    if opts.header.incremental && opts.header.section_renames.is_empty() && opts.header.segment_renames.is_empty() {
        bald_macho_core::add_incremental_sections(&mut out_secs);
    }
    let thunks = if arch == bald_macho_core::Arch::Arm64 {
        bald_macho_thunks::plan(&objects, &object_names, &mut out_secs, &mut placements)?
    } else {
        bald_macho_thunks::BranchThunks::default()
    };
    let mut original_sizes = (arch == bald_macho_core::Arch::X86_64 && opts.header.incremental)
        .then(|| out_secs.iter().map(|s| s.size).collect::<Vec<_>>());
    let ImageLayout {
        text_out,
        data_out,
        install_name,
        sizeofcmds,
        arm64e,
        chained,
        text_vmsize,
        text_filesize,
        data_vmaddr,
        data_vmsize,
        data_fileoff,
        data_segs,
        linkedit_fileoff,
    } = loop {
        let image = layout_image(
            LayoutRequest {
                output,
                options: LayoutOptions {
                    sectalign: opts.sectalign,
                    install_name: opts.install_name,
                    chained_fixups: opts.chained_fixups,
                    init_routine: opts.init.is_some(),
                    rpaths: opts.rpaths,
                    headerpad: opts.headerpad,
                    headerpad_max: opts.headerpad_max,
                    segprot: opts.segprot,
                    header: &opts.header,
                    segments: &section_boundaries.segment_names(),
                    bounded: &(section_boundaries.section_ids().into_iter())
                        .chain(synthetic.sectcreate.iter().map(|&(section, _)| section))
                        .collect::<Vec<_>>(),
                    platform_version: opts.platform_version,
                },
                objects: &objects,
                dylibs: &dylibs,
                out_secs: &mut out_secs,
                arch,
                page,
                mode,
            },
            opts.replan.as_deref(),
        )?;
        if arch != bald_macho_core::Arch::X86_64
            || bald_macho_discover::far_got::extend(
                &out_secs,
                &placements,
                &objects,
                &object_names,
                &globals,
                &synthetic,
                bald_macho_discover::far_got::Slots {
                    imports: &got_names,
                    names: &mut local_got_names,
                    defs: &mut local_got_def,
                    owners: &mut local_got_owner,
                },
            ) == 0
        {
            break image;
        }
        // Replan until GOT growth creates no further out-of-range loads.
        // Restore input sizes so incremental reserves are applied just once.
        if let Some(sizes) = &original_sizes {
            for (section, size) in out_secs.iter_mut().zip(sizes) {
                section.size = *size;
            }
        }
        bald_macho_link_synthetics::grow_got(
            &mut out_secs,
            &mut synthetic.got,
            got_names.len() + local_got_names.len(),
            &opts.header,
        )?;
        if let Some(sizes) = &mut original_sizes {
            *sizes = out_secs.iter().map(|s| s.size).collect();
        }
    };
    // __PAGEZERO and __TEXT, then the data segments, for segment$ bounds.
    let mut segments: Vec<(&str, u64, u64)> = vec![("__TEXT", base, text_vmsize)];
    if !dylib && base > 0 {
        segments.push(("__PAGEZERO", 0, base));
    }
    segments.extend((data_segs.iter()).map(|segment| (segment.name.as_str(), segment.vmaddr, segment.vmsize)));
    let addresses = bald_macho_link_image::addresses::resolve(AddressRequest {
        options: AddressOptions {
            dylib,
            static_executable: matches!(mode, bald_macho_core::OutputMode::StaticExecutable),
            entry: opts.entry,
            demangle: opts.demangle,
            stub_size,
        },
        image: AddressImage { out_secs: &out_secs, placements: &placements, objects: &objects, synthetic: &synthetic },
        imports: AddressImports {
            stub_names: &stub_names,
            objc_stub_names: &objc_stub_names,
            got_names: &got_names,
            local_got_names: &local_got_names,
            local_got_owner: &local_got_owner,
            tlvp_names: &tlvp_names,
            tlvp_owner: &tlvp_owner,
            all: import_all,
        },
        symbols: AddressSymbols {
            names: &names,
            alias_common_targets,
            section_boundaries: &section_boundaries,
            segments: &segments,
            globals: &mut globals,
        },
        section_order: (&text_out, &data_out),
    })?;
    let BuiltImage {
        output: mut image,
        out_secs,
        imports,
        common_symbols,
        section_order,
        entry,
        init_routine,
        local_got_rebases,
        tlvp_rebases,
        tlvp_imports,
    } = bald_macho_link_image::image::build(ImageRequest {
        options: ImageOptions {
            arch,
            page,
            init: opts.init,
            demangle: opts.demangle,
            sectcreate: opts.sectcreate,
            stub_size,
            linkedit_fileoff,
            flat_ok,
        },
        link: ImageLink {
            objects: &objects,
            placements: &placements,
            names: &names,
            globals: &globals,
            import_ordinal: &import_ordinal,
        },
        synthetics: ImageSynthetics {
            synthetic: &synthetic,
            stub_names: &stub_names,
            objc_stub_names: &objc_stub_names,
            objc_msg_send,
            got_names: &got_names,
            local_got_names: &local_got_names,
            local_got_def: &local_got_def,
            local_got_owner: &local_got_owner,
            tlvp_names: &tlvp_names,
            tlvp_local: &tlvp_local,
            tlvp_owner: &tlvp_owner,
        },
        out_secs,
        addresses,
    })?;
    init_offsets.write(
        &mut image,
        &bald_macho_reloc_target::RelocTargetContext {
            out_secs: &out_secs,
            placements: &placements,
            objects: &objects,
            object_names: &object_names,
            globals: &globals,
            demangle: opts.demangle,
        },
        &imports,
        base,
    )?;
    phase("macho-layout");
    // A patch could move a section or segment while its section$/segment$
    // bounds keep their recorded addresses, cannot keep branch-thunk islands,
    // and rebuilds the export trie without re-exports.
    let record_patch = opts.record_patch && section_boundaries.is_empty() && thunks.is_empty() && reexports.is_empty();
    let section_offsets = record_patch.then(|| PatchSource::offsets(&out_secs));
    // Converted tables retain a plain-byte snapshot: unchanged initializer
    // inputs do not prevent patching an ordinary function body. Their input
    // and output shapes differ, so the general placer must not replay them.
    let incremental = (record_patch && opts.header.incremental && init_offsets.is_empty())
        .then(|| (PatchSource::sections(&out_secs), imports.clone()));
    let emitted = finish(FinishInput {
        context: FinishContext {
            replan: opts.replan.as_deref(),
            output,
            early_output: opts.early_output,
            phase,
            link: FinishLink {
                objects: &objects,
                placements: &placements,
                folds: &folds,
                names: &names,
                object_names: &object_names,
                globals: &globals,
                hidden_weak: &hidden_weak,
            },
            dynamic: FinishDynamic {
                dylibs: &dylibs,
                native_weak_overrides: &native_weak_overrides,
                loader_weak_exports: opts.loader_weak_exports,
                imported_weak_defs: &imported_weak_defs,
                import_ordinal: &import_ordinal,
                weak_imports: &weak_imports,
                local_got_names: &local_got_names,
                tlvp_names: &tlvp_names,
                pers_idx: &pers_idx,
                stub_names: &stub_names,
                got_names: &got_names,
                weak_defs: &weak_defs,
                interposable: &interposable,
                reexports: &reexports,
                reexport_ordinals: reexport_ordinals.as_ref(),
            },
            policies: FinishPolicies {
                optimize_hints: opts.optimize_hints,
                demangle: opts.demangle,
                emit: EmitOptions {
                    symbols: EmitSymbolOptions {
                        folded: (!opts.header.keep_icf_stabs && !folds.is_empty()).then_some(&folds),
                        discard_locals: opts.discard_locals,
                        debug_map: !opts.strip_debug,
                        ast_paths: opts.ast_paths,
                        exported: opts.exported_symbols,
                        unexported: opts.unexported_symbols,
                        aliases: opts.aliases,
                        oso_prefix: opts.oso_prefix,
                    },
                    commands: EmitCommandOptions {
                        header: &opts.header,
                        flat_namespace: opts.flat_namespace,
                        compatibility_version: opts.compatibility_version,
                        current_version: opts.current_version,
                        platform_version: opts.platform_version,
                        rpaths: opts.rpaths,
                    },
                    map: opts.emit_map,
                    dead_strip: opts.dead_strip,
                },
            },
        },
        config: FinishConfig { arch, mode, page, arm64e, chained, install_name, sizeofcmds, dylib_uses },
        fixups: FinishFixups {
            imports,
            common_syms: common_symbols,
            local_got_rebases,
            tlvp_rebases,
            tlvp_imports,
            tlvp_sec: synthetic.tlvp,
            unwind_sec: synthetic.unwind,
            stubs_sec: synthetic.stubs,
            got_sec: synthetic.got,
            got_addr: bald_macho_link_image::addresses::section_addr(&out_secs, synthetic.got),
            tlvp_addr: bald_macho_link_image::addresses::section_addr(&out_secs, synthetic.tlvp),
            thunks,
        },
        image: FinishImage {
            out: image,
            out_secs,
            text_out,
            sec_order: section_order,
            entry_addr: entry,
            init_routine,
            text_filesize,
            text_vmsize,
            data_fileoff,
            data_vmaddr,
            data_vmsize,
            data_segs,
            linkedit_fileoff,
        },
    })?;
    let incremental = incremental.map(|(sections, imports)| IncrementalSource {
        lto_facts: opts.lto_facts.clone(),
        has_weak_exports: emitted.weak_exports,
        weak_dylib_imports: imported_weak_defs,
        dead_strip: opts.dead_strip,
        optional_dylibs,
        has_weak_dylib_exports,
        names: std::mem::take(&mut names),
        object_names: std::mem::take(&mut object_names),
        globals: std::mem::take(&mut globals),
        sections,
        imports,
        import_ordinal: std::mem::take(&mut import_ordinal),
        weak_imports: std::mem::take(&mut weak_imports),
    });
    let patch = section_offsets
        .map(|offsets| PatchSource::take(&mut objects, &mut placements, &mut folds, offsets, incremental));
    if opts.retain_link {
        let _retained = ProcessLifetime::new((
            objects,
            dylibs,
            names,
            object_names,
            placements,
            globals,
            folds,
            live,
            commons,
            hidden_weak,
            (stub_names, got_names),
        ));
    }
    Ok(LinkedImage {
        image: emitted.image,
        holes: emitted.holes,
        linkedit: emitted.linkedit,
        linkedit_start: emitted.linkedit_start,
        early: emitted.early,
        map: emitted.map,
        unused_dylibs,
        alias_warnings,
        signature: emitted.signature,
        patch,
    })
}
