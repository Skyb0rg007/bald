use bald_error::implementation::{integer_context, missing};
mod aliases;
mod dynsym;
mod registers;
use anyhow::Result;
use bald_input_types::{DsoId, DynamicSymbolId, FileRef, GlobalId};
use bald_layout_dyn_select::DynamicSelection;
use bald_layout_dyn_strings::{base, strings, versions};
use bald_layout_script_types::OutSecs;
use bald_layout_types::{DynamicMetadata, GlobalSet};
use bald_resolve_types::Resolution;
use rustc_hash::FxHashMap;
#[derive(Clone, Copy)]
pub struct DynInfoOptions<'a> {
    pub noinhibit_exec: bool,
    pub no_combreloc: bool,
    pub ignore_data_address_equality: bool,
    pub ignore_function_address_equality: bool,
    pub script: Option<&'a bald_script_sections::Sections>,
    pub dso_positions: &'a [usize],
    pub arch: bald_elf_types::Arch,
    pub lld: bool,
    pub shared: bool,
    pub pie: bool,
    pub export_dynamic: bool,
    pub hash_style: bald_args_elf::HashStyle,
    pub soname: Option<&'a str>,
    pub output_basename: &'a str,
    pub rpath: Option<&'a str>,
    pub legacy_rpath: bool,
    pub audit: Option<&'a str>,
    pub depaudit: Option<&'a str>,
    pub filter: &'a [String],
    pub auxiliary: &'a [String],
    pub version_script: Option<&'a bald_version_script::VersionScript>,
    /// Where warnings go; None reports none.
    pub diagnostics: Option<&'a bald_args_diagnostics::Diagnostics>,
    /// Keeps a warning for a null or patch relink to repeat.
    pub replay_warning: Option<&'a bald_layout_dyn_common::needed::ReplayWarning<'a>>,
}
pub struct DynInfoRequest<'a> {
    pub direct_sites: Option<Box<bald_reloc_recovery_records::DirectSites>>,
    pub files: &'a [FileRef<'a>],
    pub dsos: &'a [bald_dynamic::SharedObject<'a>],
    pub resolution: &'a Resolution<'a>,
    pub dso_name_globals: &'a [Option<GlobalId>],
    pub outsecs: &'a mut OutSecs,
    pub options: DynInfoOptions<'a>,
    pub import_flags: &'a bald_layout_dyn_select::ImportFlags,
    pub import_order: &'a [GlobalId],
    pub exports: Vec<GlobalId>,
    pub export_node: bald_version_script::ExportNodes,
    pub explicit_ver: FxHashMap<GlobalId, (Vec<u8>, bool)>,
    pub preemptible: GlobalSet,
    pub selection: DynamicSelection,
    pub relr_provider: Option<DsoId>,
    pub mark_plt: bool,
}
pub fn build_dyn_info(request: DynInfoRequest<'_>) -> Result<DynamicMetadata> {
    let DynInfoRequest {
        mut direct_sites,
        files,
        dsos,
        resolution,
        dso_name_globals,
        outsecs,
        options,
        import_flags,
        import_order,
        exports,
        export_node,
        explicit_ver,
        preemptible,
        selection,
        relr_provider,
        mark_plt,
    } = request;
    let DynamicSelection {
        archive_order,
        used_dsos,
        dso_identities,
        retained_dsos,
        participating_naked,
        effective_dynamic,
    } = selection;
    let script_dso_definitions =
        options.script.filter(|_| !options.lld && !retained_dsos.is_empty()).map_or_else(Vec::new, |script| {
            let mut names = script.symbol_refs();
            names.sort_unstable();
            names.dedup();
            names
                .into_iter()
                .filter_map(|name| {
                    retained_dsos
                        .iter()
                        .filter(|id| dsos[id.index()].defs.contains_key(name))
                        .map(|id| options.dso_positions.get(id.index()).copied().unwrap_or(usize::MAX))
                        .min()
                        .map(|position| (name.to_vec(), position))
                })
                .collect()
        });
    let mut dynsym_undef_overrides = base::undef_overrides(resolution, &effective_dynamic);
    if !options.lld && !dsos.is_empty() {
        for &id in &exports {
            let global = &resolution.globals[id.index()];
            let bald_resolve_types::Definition::Section(origin) = global.def else { continue };
            let file = &files[origin.file.index()];
            let symbol = &file.symbols[origin.sym.index()];
            if symbol.st_size != 0 && symbol.binding() != bald_elf_types::STB_WEAK {
                continue;
            }
            if let Some(prior) = dsos
                .iter()
                .filter(|dso| dso.rank != 0 && dso.rank < file.origin.rank())
                .find_map(|dso| dso.defs.get(global.name))
            {
                let functions = [bald_elf_types::STT_FUNC, bald_elf_types::STT_GNU_IFUNC];
                let kind = if symbol.binding() == bald_elf_types::STB_WEAK
                    && !(functions.contains(&symbol.sym_type()) && functions.contains(&prior.sym_type))
                {
                    prior.sym_type
                } else {
                    symbol.sym_type()
                };
                dynsym_undef_overrides
                    .insert(id, (u16::from(kind), if symbol.st_size == 0 { prior.size } else { symbol.st_size }));
            }
        }
    }
    let mut imports = bald_layout_dyn_imports::classify(
        files,
        dsos,
        resolution,
        bald_layout_dyn_imports::ImportPolicy {
            retained_dsos: &retained_dsos,
            ignore_data_address_equality: options.ignore_data_address_equality,
            ignore_function_address_equality: options.ignore_function_address_equality,
            arch: options.arch,
            shared: options.shared,
            pie: options.pie,
            lld: options.lld,
            noinhibit_exec: options.noinhibit_exec,
            diagnostics: options.diagnostics,
        },
        import_flags,
        import_order,
        &effective_dynamic,
    )?;
    if let Some(sites) = &mut direct_sites {
        let recovered: rustc_hash::FxHashSet<_> = imports.recovered_direct.iter().copied().collect();
        sites.retain(|site| recovered.contains(&site.global));
        if sites.rows().is_empty() {
            direct_sites = None;
        }
    }
    u32::try_from(imports.copies.len()).map_err(|error| integer_context(error, "COPY relocation count exceeds u32"))?;
    let mut dynstr = vec![0];
    let mut definitions = versions::build_definitions(
        &mut dynstr,
        options.version_script,
        options.soname.unwrap_or(options.output_basename),
        exports,
        &explicit_ver,
        !options.lld && !options.shared,
    )?;
    if let Some(script) = options.version_script {
        versions::mark_empty_definitions(
            &mut definitions,
            script,
            resolution.globals.iter().filter_map(|global| {
                matches!(
                    global.def,
                    bald_resolve_types::Definition::Section(_)
                        | bald_resolve_types::Definition::Common { .. }
                        | bald_resolve_types::Definition::Absolute { .. }
                        | bald_resolve_types::Definition::LinkerDefined
                )
                .then_some(global.name)
            }),
        );
    }
    let mut symbols = dynsym::build(
        dynstr,
        resolution,
        dsos,
        dynsym::DynsymPolicy {
            lld: options.lld,
            shared: options.shared,
            export_dynamic: options.export_dynamic,
            hash_style: options.hash_style,
        },
        dynsym::DynsymInputs {
            copies: &imports.copies,
            exports: &definitions.exports,
            canonical_plts: &imports.canonical_plts,
            import_order,
            participating_naked: &participating_naked,
            explicit_versions: &explicit_ver,
        },
    )?;
    if matches!(options.arch, bald_elf_types::Arch::Ppc64 | bald_elf_types::Arch::Ppc64Be) {
        base::ppc64_local_entries(dsos, resolution, &effective_dynamic, &symbols.dynsyms, &mut dynsym_undef_overrides);
    }
    let loader = strings::append_loader_strings(
        &mut symbols.dynstr,
        dsos,
        &used_dsos,
        &dso_identities,
        strings::LoaderStrings {
            archive_order: archive_order.as_deref(),
            shared: options.shared,
            soname: options.soname,
            rpath: options.rpath,
            audit: options.audit,
            depaudit: options.depaudit,
            filter: options.filter,
            auxiliary: options.auxiliary,
        },
    )?;
    let displaced = bald_layout_dyn_copies::displaced_commons(&imports.copies, resolution);
    let aliases = aliases::build_copy_aliases(
        &imports.copies,
        aliases::AliasTables { dynstr: &mut symbols.dynstr, hashes: &mut symbols.hashes },
        dsos,
        resolution,
        &effective_dynamic,
        aliases::AliasPolicy {
            allow_protected: options.lld && options.ignore_data_address_equality
                || !options.lld && bald_layout_dyn_imports::protected::gnu(options.arch).copy_with_warning,
            lld: options.lld,
            hash_style: options.hash_style,
            cache_hashes: symbols.cached_hashes,
            retained_dsos: &retained_dsos,
            dso_name_globals,
            displaced: &displaced,
        },
    )?;
    let defined = imports
        .copies
        .len()
        .checked_add(definitions.exports.len() - symbols.unhashed_exports)
        .and_then(|count| count.checked_add(symbols.canonical_dynsyms as usize))
        .ok_or_else(|| missing("defined dynamic-symbol count overflows usize"))?;
    let gnu_hash_nexports =
        defined.checked_add(aliases.records.len()).ok_or_else(|| missing("GNU hash export count overflows usize"))?;
    let total_dynamic_symbols = symbols
        .dynsyms
        .len()
        .checked_add(aliases.records.len())
        .and_then(|count| count.checked_add(1))
        .ok_or_else(|| missing("dynamic-symbol count overflows usize"))?;
    u32::try_from(total_dynamic_symbols).map_err(|error| integer_context(error, "dynamic-symbol count exceeds u32"))?;
    let gnu_hash_symoffset = symbols
        .dynsyms
        .len()
        .checked_sub(defined)
        .and_then(|count| count.checked_add(1))
        .ok_or_else(|| missing("defined dynamic-symbol count exceeds the dynamic table"))?;
    let gnu_hash_symoffset = DynamicSymbolId::from_u32(
        u32::try_from(gnu_hash_symoffset)
            .map_err(|error| integer_context(error, "dynamic-symbol offset exceeds u32"))?,
    );
    let gnu_hash_nexports = u32::try_from(gnu_hash_nexports)
        .map_err(|error| integer_context(error, "GNU hash export count exceeds u32"))?;
    let mut requirements = versions::build_requirements(
        &mut symbols.dynstr,
        dsos,
        resolution,
        &effective_dynamic,
        versions::RequirementInputs {
            lld: options.lld,
            needed_names: if options.lld { &loader.needed } else { &[] },
            dynsyms: &symbols.dynsyms,
            verdefs: &definitions.records,
            definitions: &definitions,
            export_node: &export_node,
            alias_versions: aliases.versions,
            relr_provider,
            mark_plt,
        },
    )?;
    let mut copy_aliases = aliases.records;
    bald_layout_dyn_gnu_order::order(
        bald_layout_dyn_gnu_order::DynsymTables {
            dynstr: &symbols.dynstr,
            dynsyms: &mut symbols.dynsyms,
            name_offsets: &mut symbols.name_offsets,
            hashes: &mut symbols.hashes,
            map: &mut symbols.map,
            aliases: &mut copy_aliases,
            versym: &mut requirements.symbols,
            symoffset: gnu_hash_symoffset,
        },
        options.hash_style != bald_args_elf::HashStyle::Sysv,
        options.hash_style != bald_args_elf::HashStyle::Gnu,
    );
    bald_layout_dyn_copies::allocate(
        (&mut imports.copies, &mut copy_aliases),
        &displaced,
        dsos,
        resolution,
        outsecs,
        &effective_dynamic,
        (options.lld, aliases.weak_copies),
    )?;
    let sparc_registers = if options.arch == bald_elf_types::Arch::Sparc64 {
        registers::build(files, resolution, &mut symbols, copy_aliases.len(), dsos, &retained_dsos)?
    } else {
        Vec::new()
    };
    if let Some((index, _)) = sparc_registers.last()
        && !requirements.symbols.is_empty()
    {
        requirements.symbols.resize(requirements.symbols.len().max(index.index() + 1), 1);
    }
    Ok(DynamicMetadata {
        recovered_direct: direct_sites,
        no_combreloc: options.no_combreloc,
        script_dso_definitions,
        lld: options.lld,
        arch: options.arch,
        shared: options.shared,
        preemptible,
        plt_syms: imports.plt_syms,
        plt_map: imports.plt_map,
        canonical_plts: imports.canonical_plts,
        glob_dat: imports.glob_dat,
        copies: imports.copies,
        exports: definitions.exports,
        abs_imports: imports.abs_imports,
        dynsyms: symbols.dynsyms,
        sparc_registers,
        unaligned_base: None,
        dynsym_undef_overrides,
        dynsym_hashes: symbols.hashes,
        dynsym_map: symbols.map,
        dynstr: symbols.dynstr,
        dynsym_name_offs: symbols.name_offsets,
        needed_off: loader.needed,
        copy_aliases,
        soname_off: loader.soname,
        runpath_off: loader.runpath,
        legacy_rpath: options.legacy_rpath,
        audit_off: loader.audit,
        depaudit_off: loader.depaudit,
        filter_offs: loader.filters,
        auxiliary_offs: loader.auxiliaries,
        gnu_hash_symoffset,
        gnu_hash_nexports,
        versym: requirements.symbols,
        verneeds: requirements.needed,
        verdefs: definitions.records,
        ppc64_multi_toc: false,
    })
}
